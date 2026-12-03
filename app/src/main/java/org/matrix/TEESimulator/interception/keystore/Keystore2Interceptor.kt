package org.matrix.TEESimulator.interception.keystore

import android.annotation.SuppressLint
import android.hardware.security.keymint.SecurityLevel
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.system.keystore2.Domain
import android.system.keystore2.IKeystoreService
import android.system.keystore2.KeyDescriptor
import android.system.keystore2.KeyEntryResponse
import java.security.SecureRandom
import java.security.cert.Certificate
import org.matrix.TEESimulator.BuildConfig
import org.matrix.TEESimulator.attestation.AttestationPatcher
import org.matrix.TEESimulator.attestation.KeyMintAttestation
import org.matrix.TEESimulator.config.ConfigurationManager
import org.matrix.TEESimulator.interception.keystore.shim.KeyMintSecurityLevelInterceptor
import org.matrix.TEESimulator.logging.KeyMintParameterLogger
import org.matrix.TEESimulator.logging.SystemLogger
import org.matrix.TEESimulator.pki.CertificateGenerator
import org.matrix.TEESimulator.pki.CertificateHelper

/**
 * Interceptor for the `IKeystoreService` on Android S (API 31) and newer.
 *
 * This version of Keystore delegates most cryptographic operations to `IKeystoreSecurityLevel`
 * sub-services (for TEE, StrongBox, etc.). This interceptor's main role is to set up interceptors
 * for those sub-services and to patch certificate chains on their way out.
 */
@SuppressLint("BlockedPrivateApi")
object Keystore2Interceptor : AbstractKeystoreInterceptor() {
    private val stubBinderClass = IKeystoreService.Stub::class.java

    // Transaction codes for the IKeystoreService interface methods we are interested in.
    private val GET_KEY_ENTRY_TRANSACTION =
        InterceptorUtils.getTransactCode(stubBinderClass, "getKeyEntry")
    private val DELETE_KEY_TRANSACTION =
        InterceptorUtils.getTransactCode(stubBinderClass, "deleteKey")
    private val UPDATE_SUBCOMPONENT_TRANSACTION =
        InterceptorUtils.getTransactCode(stubBinderClass, "updateSubcomponent")
    private val LIST_ENTRIES_TRANSACTION =
        InterceptorUtils.getTransactCode(stubBinderClass, "listEntries")
    private val LIST_ENTRIES_BATCHED_TRANSACTION =
        if (Build.VERSION.SDK_INT >= 34)
            InterceptorUtils.getTransactCode(stubBinderClass, "listEntriesBatched")
        else null
    private val GRANT_TRANSACTION = InterceptorUtils.getTransactCode(stubBinderClass, "grant")
    private val UNGRANT_TRANSACTION = InterceptorUtils.getTransactCode(stubBinderClass, "ungrant")

    override val transactionCodes: IntArray
        get() =
            listOfNotNull(
                    GET_KEY_ENTRY_TRANSACTION,
                    DELETE_KEY_TRANSACTION,
                    UPDATE_SUBCOMPONENT_TRANSACTION,
                    LIST_ENTRIES_TRANSACTION,
                    LIST_ENTRIES_BATCHED_TRANSACTION,
                    GRANT_TRANSACTION,
                    UNGRANT_TRANSACTION,
                )
                .toIntArray()

    private val transactionNames: Map<Int, String> by lazy {
        stubBinderClass.declaredFields
            .filter {
                it.isAccessible = true
                it.type == Int::class.java && it.name.startsWith("TRANSACTION_")
            }
            .associate { field -> (field.get(null) as Int) to field.name.split("_")[1] }
    }

    private const val RESPONSE_PERMISSION_DENIED = 6
    private const val RESPONSE_KEY_NOT_FOUND = 7
    private const val KEY_PERMISSION_GET_INFO = 0x4
    private const val KEY_PERMISSION_UPDATE = 0x80
    private const val GRANT_PUBLIC_API_SDK = 36

    override val serviceName = "android.system.keystore2.IKeystoreService/default"
    override val processName = "keystore2"
    override val injectionCommand = "exec ./inject `pidof keystore2` libTEESimulator.so entry"

    /**
     * This method is called once the main service is hooked. It proceeds to find and hook the
     * security level sub-services (e.g., TEE, StrongBox).
     */
    override fun onInterceptorReady(service: IBinder, backdoor: IBinder) {
        val keystoreInterface = IKeystoreService.Stub.asInterface(service)
        setupSecurityLevelInterceptors(keystoreInterface, backdoor)
    }

    private fun setupSecurityLevelInterceptors(service: IKeystoreService, backdoor: IBinder) {
        // Attempt to get and intercept the TEE security level service.
        runCatching {
            service.getSecurityLevel(SecurityLevel.TRUSTED_ENVIRONMENT)?.let { tee ->
                SystemLogger.info("Found TEE SecurityLevel. Registering interceptor...")
                val interceptor =
                    KeyMintSecurityLevelInterceptor(tee, SecurityLevel.TRUSTED_ENVIRONMENT)
                register(backdoor, tee.asBinder(), interceptor)
            }
        }
            .onFailure { SystemLogger.error("Failed to intercept TEE SecurityLevel.", it) }

        // Attempt to get and intercept the StrongBox security level service.
        runCatching {
            service.getSecurityLevel(SecurityLevel.STRONGBOX)?.let { strongbox ->
                SystemLogger.info("Found StrongBox SecurityLevel. Registering interceptor...")
                val interceptor =
                    KeyMintSecurityLevelInterceptor(strongbox, SecurityLevel.STRONGBOX)
                register(backdoor, strongbox.asBinder(), interceptor)
            }
        }
            .onFailure { SystemLogger.error("Failed to intercept StrongBox SecurityLevel.", it) }
    }

    override fun onPreTransact(
        txId: Long,
        target: IBinder,
        code: Int,
        flags: Int,
        callingUid: Int,
        callingPid: Int,
        data: Parcel,
    ): TransactionResult {
        if (code == LIST_ENTRIES_TRANSACTION || code == LIST_ENTRIES_BATCHED_TRANSACTION) {
            logTransaction(txId, transactionNames[code]!!, callingUid, callingPid, true)

            val packages = ConfigurationManager.getPackagesForUid(callingUid).joinToString()
            val isGMS = packages.contains("com.google.android.gms")

            if (isGMS || ConfigurationManager.shouldSkipUid(callingUid)) {
                return TransactionResult.ContinueAndSkipPost
            } else {
                return TransactionResult.Continue
            }
        } else if (
            code == GET_KEY_ENTRY_TRANSACTION ||
                code == DELETE_KEY_TRANSACTION ||
                code == UPDATE_SUBCOMPONENT_TRANSACTION
        ) {
            logTransaction(txId, transactionNames[code]!!, callingUid, callingPid)

            if (code == UPDATE_SUBCOMPONENT_TRANSACTION) {
                if (ConfigurationManager.shouldSkipUid(callingUid))
                    return TransactionResult.ContinueAndSkipPost
                return handleUpdateSubcomponent(callingUid, data)
            }

            data.enforceInterface(IKeystoreService.DESCRIPTOR)
            val descriptor =
                data.readTypedObject(KeyDescriptor.CREATOR)
                    ?: return TransactionResult.ContinueAndSkipPost

            if (code == GET_KEY_ENTRY_TRANSACTION && descriptor.domain == Domain.GRANT) {
                val grant =
                    KeyMintSecurityLevelInterceptor.resolveGrant(descriptor.nspace, callingUid)
                if (grant == null) {
                    return if (
                        KeyMintSecurityLevelInterceptor.softwareGrants.containsKey(
                            descriptor.nspace
                        )
                    )
                        InterceptorUtils.createErrorReply(RESPONSE_KEY_NOT_FOUND)
                    else TransactionResult.ContinueAndSkipPost
                }
                if ((grant.accessVector and KEY_PERMISSION_GET_INFO) == 0) {
                    return InterceptorUtils.createErrorReply(RESPONSE_PERMISSION_DENIED)
                }
                val response =
                    KeyMintSecurityLevelInterceptor.getGeneratedKeyResponse(grant.ownerKeyId)
                        ?: return InterceptorUtils.createErrorReply(RESPONSE_KEY_NOT_FOUND)
                return InterceptorUtils.createTypedObjectReply(response)
            }

            if (ConfigurationManager.shouldSkipUid(callingUid))
                return TransactionResult.ContinueAndSkipPost

            if (descriptor.alias != null) {
                SystemLogger.info("Handling ${transactionNames[code]!!} ${descriptor.alias}")
            } else {
                if (code == DELETE_KEY_TRANSACTION && descriptor.domain == Domain.KEY_ID) {
                    val generatedKey =
                        KeyMintSecurityLevelInterceptor.findGeneratedKeyByKeyId(
                            callingUid,
                            descriptor.nspace,
                        )
                    val keyId =
                        generatedKey?.let { info ->
                            KeyMintSecurityLevelInterceptor.generatedKeys.entries
                                .firstOrNull {
                                    it.value.nspace == info.nspace && it.key.uid == callingUid
                                }
                                ?.key
                        }
                    if (keyId != null) {
                        KeyMintSecurityLevelInterceptor.cleanupKeyData(keyId)
                        SystemLogger.info(
                            "[TX_ID: $txId] Deleted cached keypair ${keyId.alias} via KEY_ID, replying with empty response."
                        )
                        return InterceptorUtils.createSuccessReply()
                    }
                    KeyMintSecurityLevelInterceptor.evictTeeResponseByKeyId(
                        callingUid,
                        descriptor.nspace,
                    )
                    return TransactionResult.ContinueAndSkipPost
                }
                if (code == GET_KEY_ENTRY_TRANSACTION && descriptor.domain == Domain.KEY_ID) {
                    KeyMintSecurityLevelInterceptor.findGeneratedKeyByKeyId(
                            callingUid,
                            descriptor.nspace,
                        )
                        ?.response
                        ?.let {
                            SystemLogger.info(
                                "[TX_ID: $txId] Found generated response via KEY_ID nspace=${descriptor.nspace}"
                            )
                            return InterceptorUtils.createTypedObjectReply(it)
                        }
                    KeyMintSecurityLevelInterceptor.findTeeResponseByKeyId(
                            callingUid,
                            descriptor.nspace,
                        )
                        ?.let {
                            SystemLogger.info(
                                "[TX_ID: $txId] Found TEE response via KEY_ID nspace=${descriptor.nspace}"
                            )
                            return InterceptorUtils.createTypedObjectReply(it)
                        }
                }
                SystemLogger.info(
                    "Skip ${transactionNames[code]!!} for key [alias, blob, domain, nspace]: [${descriptor.alias}, ${descriptor.blob}, ${descriptor.domain}, ${descriptor.nspace}]"
                )
                return TransactionResult.ContinueAndSkipPost
            }
            val keyId = KeyIdentifier(callingUid, descriptor.alias)

            if (code == DELETE_KEY_TRANSACTION) {
                if (KeyMintSecurityLevelInterceptor.generatedKeys.containsKey(keyId)) {
                    KeyMintSecurityLevelInterceptor.cleanupKeyData(keyId)
                    SystemLogger.info(
                        "[TX_ID: $txId] Deleted cached keypair ${descriptor.alias}, replying with empty response."
                    )
                    return InterceptorUtils.createSuccessReply()
                }
                KeyMintSecurityLevelInterceptor.evictTeeResponse(keyId)
                return TransactionResult.ContinueAndSkipPost
            }

            val response =
                KeyMintSecurityLevelInterceptor.getGeneratedKeyResponse(keyId)
                    ?: return TransactionResult.Continue

            if (BuildConfig.DEBUG) {
                if (KeyMintSecurityLevelInterceptor.isAttestationKey(keyId))
                    SystemLogger.info("${descriptor.alias} was an attestation key")

                SystemLogger.info("[TX_ID: $txId] Found generated response for ${descriptor.alias}:")
                response.metadata?.authorizations?.forEach {
                    KeyMintParameterLogger.logParameter(it.keyParameter)
                }
            }
            return InterceptorUtils.createTypedObjectReply(response)
        } else if (code == GRANT_TRANSACTION) {
            logTransaction(txId, transactionNames[code] ?: "grant", callingUid, callingPid)
            data.enforceInterface(IKeystoreService.DESCRIPTOR)
            val key =
                data.readTypedObject(KeyDescriptor.CREATOR)
                    ?: return TransactionResult.ContinueAndSkipPost
            val granteeUid = data.readInt()
            val accessVector = data.readInt()
            val ownerKeyId =
                resolveOwnerKeyId(key, callingUid)
                    ?.takeIf { KeyMintSecurityLevelInterceptor.ownsKeyResponse(it) }
                    ?: return TransactionResult.ContinueAndSkipPost

            if (Build.VERSION.SDK_INT < GRANT_PUBLIC_API_SDK) {
                return InterceptorUtils.createErrorReply(RESPONSE_PERMISSION_DENIED)
            }

            val grantId =
                KeyMintSecurityLevelInterceptor.issueGrant(ownerKeyId, granteeUid, accessVector)
            val reply =
                KeyDescriptor().apply {
                    domain = Domain.GRANT
                    nspace = grantId
                    alias = null
                    blob = null
                }
            return InterceptorUtils.createTypedObjectReply(reply)
        } else if (code == UNGRANT_TRANSACTION) {
            logTransaction(txId, transactionNames[code] ?: "ungrant", callingUid, callingPid)
            data.enforceInterface(IKeystoreService.DESCRIPTOR)
            val key =
                data.readTypedObject(KeyDescriptor.CREATOR)
                    ?: return TransactionResult.ContinueAndSkipPost
            val granteeUid = data.readInt()
            val ownerKeyId =
                resolveOwnerKeyId(key, callingUid)
                    ?.takeIf { KeyMintSecurityLevelInterceptor.ownsKeyResponse(it) }
                    ?: return TransactionResult.ContinueAndSkipPost

            if (Build.VERSION.SDK_INT < GRANT_PUBLIC_API_SDK) {
                return InterceptorUtils.createErrorReply(RESPONSE_PERMISSION_DENIED)
            }

            KeyMintSecurityLevelInterceptor.revokeGrant(ownerKeyId, granteeUid)
            return InterceptorUtils.createSuccessReply()
        } else {
            logTransaction(
                txId,
                transactionNames[code] ?: "unknown code=$code",
                callingUid,
                callingPid,
                true,
            )
        }

        // Let most calls go through to the real service.
        return TransactionResult.ContinueAndSkipPost
    }

    override fun onPostTransact(
        txId: Long,
        target: IBinder,
        code: Int,
        flags: Int,
        callingUid: Int,
        callingPid: Int,
        data: Parcel,
        reply: Parcel?,
        resultCode: Int,
    ): TransactionResult {
        if (target != keystoreService || reply == null || InterceptorUtils.hasException(reply))
            return TransactionResult.SkipTransaction

        if (code == UPDATE_SUBCOMPONENT_TRANSACTION) {
            if (resultCode != 0) return TransactionResult.SkipTransaction
            data.enforceInterface(IKeystoreService.DESCRIPTOR)
            val descriptor =
                data.readTypedObject(KeyDescriptor.CREATOR)
                    ?: return TransactionResult.SkipTransaction
            val keyId =
                when (descriptor.domain) {
                    Domain.APP -> descriptor.alias?.let { KeyIdentifier(callingUid, it) }
                    Domain.KEY_ID ->
                        KeyMintSecurityLevelInterceptor.teeResponses.entries
                            .firstOrNull {
                                it.key.uid == callingUid &&
                                    it.value.metadata?.key?.nspace == descriptor.nspace
                            }
                            ?.key
                    else -> null
                } ?: return TransactionResult.SkipTransaction
            val publicCert = data.createByteArray()
            val certificateChain = data.createByteArray()
            KeyMintSecurityLevelInterceptor.patchedChains.remove(keyId)
            KeyMintSecurityLevelInterceptor.teeResponses[keyId]?.metadata?.apply {
                certificate = publicCert
                this.certificateChain = certificateChain
            }
            return TransactionResult.SkipTransaction
        }

        if (code == LIST_ENTRIES_TRANSACTION || code == LIST_ENTRIES_BATCHED_TRANSACTION) {
            logTransaction(txId, "post-${transactionNames[code]!!}", callingUid, callingPid)

            return runCatching {
                val isBatchMode = code == LIST_ENTRIES_BATCHED_TRANSACTION
                val params =
                    ListEntriesHandler.cacheParameters(txId, data, isBatchMode)
                        ?: throw Exception("Abort updating entries for invalid parameters.")
                val updatedKeyDescriptors =
                    ListEntriesHandler.injectGeneratedKeys(txId, callingUid, params, reply)
                InterceptorUtils.createTypedArrayReply(updatedKeyDescriptors)
            }
                .getOrElse {
                    SystemLogger.error(
                        "[TX_ID: $txId] Failed to update the result of ${transactionNames[code]!!}.",
                        it,
                    )
                    TransactionResult.SkipTransaction
                }
        } else if (code == GET_KEY_ENTRY_TRANSACTION) {
            data.enforceInterface(IKeystoreService.DESCRIPTOR)
            val keyDescriptor =
                data.readTypedObject(KeyDescriptor.CREATOR)
                    ?: return TransactionResult.SkipTransaction
            if (keyDescriptor.alias == null) return TransactionResult.SkipTransaction

            logTransaction(
                txId,
                "post-${transactionNames[code]!!} ${keyDescriptor.alias}",
                callingUid,
                callingPid,
            )

            runCatching {
                val response = reply.readTypedObject(KeyEntryResponse.CREATOR)!!
                val keyId = KeyIdentifier(callingUid, keyDescriptor.alias)

                val authorizations = response.metadata.authorizations
                val parsedParameters =
                    KeyMintAttestation(
                        authorizations?.map { it.keyParameter }?.toTypedArray() ?: emptyArray()
                    )

                if (parsedParameters.isImportKey()) {
                    SystemLogger.info("[TX_ID: $txId] Skip patching for imported keys.")
                    return TransactionResult.SkipTransaction
                }

                if (parsedParameters.isAttestKey()) {
                    SystemLogger.warning(
                        "[TX_ID: $txId] Found hardware attest key ${keyId.alias} in the reply."
                    )
                    // Attest keys that are not under our control should be overriden.
                    val keyData =
                        CertificateGenerator.generateAttestedKeyPair(
                            callingUid,
                            keyId.alias,
                            null,
                            parsedParameters,
                            response.metadata.keySecurityLevel,
                        ) ?: throw Exception("Failed to create overriding attest key pair.")

                    CertificateHelper.updateCertificateChain(
                            callingUid,
                            response.metadata,
                            keyData.second.toTypedArray(),
                        )
                        .getOrThrow()
                    KeyMintSecurityLevelInterceptor.teeResponses[keyId] = response

                    val key = response.metadata.key!!
                    key.nspace = SecureRandom().nextLong()
                    KeyMintSecurityLevelInterceptor.generatedKeys[keyId] =
                        KeyMintSecurityLevelInterceptor.GeneratedKeyInfo(
                            keyData.first,
                            key.nspace,
                            response,
                        )
                    KeyMintSecurityLevelInterceptor.attestationKeys.add(keyId)
                    return InterceptorUtils.createTypedObjectReply(response)
                }

                val originalChain = CertificateHelper.getCertificateChain(response)

                // Check if we should perform attestation patch.
                if (originalChain == null || originalChain.size < 2) {
                    SystemLogger.info(
                        "[TX_ID: $txId] Skip patching short certificate chain of length ${originalChain?.size}."
                    )
                    return TransactionResult.SkipTransaction
                }

                // First, try to retrieve the already-patched chain from our cache to ensure
                // consistency.
                val cachedChain = KeyMintSecurityLevelInterceptor.getPatchedChain(keyId)

                val finalChain: Array<Certificate>
                if (cachedChain != null) {
                    SystemLogger.debug(
                        "[TX_ID: $txId] Using cached patched certificate chain for $keyId."
                    )
                    finalChain = cachedChain
                } else {
                    // If no chain is cached (e.g., key existed before simulator started),
                    // perform a live patch as a fallback. This may still be detectable.
                    SystemLogger.info(
                        "[TX_ID: $txId] No cached chain for $keyId. Performing live patch as a fallback."
                    )
                    finalChain = AttestationPatcher.patchCertificateChain(originalChain, callingUid)

                    KeyMintSecurityLevelInterceptor.patchedChains[keyId] = finalChain
                    SystemLogger.debug("Cached patched certificate chain for $keyId.")
                }

                CertificateHelper.updateCertificateChain(
                        callingUid,
                        response.metadata,
                        finalChain,
                    )
                    .getOrThrow()

                return InterceptorUtils.createTypedObjectReply(response)
            }
                .onFailure {
                    SystemLogger.error(
                        "[TX_ID: $txId] Failed to modify hardware KeyEntryResponse.",
                        it,
                    )
                    return TransactionResult.SkipTransaction
                }
        }
        return TransactionResult.SkipTransaction
    }

    private fun resolveOwnerKeyId(descriptor: KeyDescriptor, callingUid: Int): KeyIdentifier? =
        when {
            descriptor.alias != null -> KeyIdentifier(callingUid, descriptor.alias)
            descriptor.domain == Domain.KEY_ID ->
                KeyMintSecurityLevelInterceptor.findGeneratedKeyByKeyId(
                        callingUid,
                        descriptor.nspace,
                    )
                    ?.let { info ->
                        KeyMintSecurityLevelInterceptor.generatedKeys.entries
                            .firstOrNull {
                                it.value.nspace == info.nspace && it.key.uid == callingUid
                            }
                            ?.key
                    }
            else -> null
        }

    private fun handleUpdateSubcomponent(callingUid: Int, data: Parcel): TransactionResult {
        data.enforceInterface(IKeystoreService.DESCRIPTOR)
        val descriptor = data.readTypedObject(KeyDescriptor.CREATOR)
        if (descriptor?.domain == Domain.GRANT) {
            val grant =
                KeyMintSecurityLevelInterceptor.resolveGrant(descriptor.nspace, callingUid)
                    ?: return if (
                        KeyMintSecurityLevelInterceptor.softwareGrants.containsKey(
                            descriptor.nspace
                        )
                    )
                        InterceptorUtils.createErrorReply(RESPONSE_KEY_NOT_FOUND)
                    else TransactionResult.ContinueAndSkipPost

            if ((grant.accessVector and KEY_PERMISSION_UPDATE) == 0) {
                return InterceptorUtils.createErrorReply(RESPONSE_PERMISSION_DENIED)
            }

            val response =
                KeyMintSecurityLevelInterceptor.getGeneratedKeyResponse(grant.ownerKeyId)
                    ?: return InterceptorUtils.createErrorReply(RESPONSE_KEY_NOT_FOUND)
            return updateSubcomponentMetadata(data, response, "grant[${descriptor.nspace}]")
        }

        val generatedKeyInfo =
            KeyMintSecurityLevelInterceptor.findGeneratedKeyByKeyId(callingUid, descriptor?.nspace)
        if (generatedKeyInfo == null) {
            return if (descriptor?.domain == Domain.APP || descriptor?.domain == Domain.KEY_ID)
                TransactionResult.Continue
            else TransactionResult.ContinueAndSkipPost
        }

        return updateSubcomponentMetadata(
            data,
            generatedKeyInfo.response,
            "key[${generatedKeyInfo.nspace}]",
        )
    }

    private fun updateSubcomponentMetadata(
        data: Parcel,
        response: KeyEntryResponse,
        label: String,
    ): TransactionResult {
        SystemLogger.info("Updating sub-component with $label")
        val metadata = response.metadata
        val publicCert = data.createByteArray()
        val certificateChain = data.createByteArray()

        metadata.certificate = publicCert
        metadata.certificateChain = certificateChain
        metadata.modificationTimeMs = System.currentTimeMillis()
        SystemLogger.verbose(
            "Key updated with sizes: [publicCert, certificateChain] = [${publicCert?.size}, ${certificateChain?.size}]"
        )

        return InterceptorUtils.createSuccessReply()
    }
}
