package io.mosip.kernel.keymanagerservice.service.impl;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyStore.PrivateKeyEntry;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.cert.Certificate;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import javax.security.auth.x500.X500Principal;

import io.mosip.kernel.signature.util.SignatureUtil;
import io.mosip.kernel.core.util.DateUtils2;
import io.mosip.kernel.keymanagerservice.dto.AllCertificatesDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CSRGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.CertificateDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CertificateInfo;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateResponseDto;
import io.mosip.kernel.keymanagerservice.dto.PublicKeyResponse;
import io.mosip.kernel.keymanagerservice.dto.RevokeKeyRequestDto;
import io.mosip.kernel.keymanagerservice.dto.RevokeKeyResponseDto;
import io.mosip.kernel.keymanagerservice.dto.SignatureCertificate;
import io.mosip.kernel.keymanagerservice.dto.SymmetricKeyGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.SymmetricKeyGenerateResponseDto;
import io.mosip.kernel.keymanagerservice.dto.SymmetricKeyRequestDto;
import io.mosip.kernel.keymanagerservice.dto.SymmetricKeyResponseDto;
import io.mosip.kernel.keymanagerservice.dto.UploadCertificateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.UploadCertificateResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CertificateChainResponseDto;
import io.mosip.kernel.keymanagerservice.helper.SubjectAlternativeNamesHelper;
import io.mosip.kernel.partnercertservice.util.PartnerCertificateManagerUtil;
import org.apache.commons.lang3.tuple.ImmutablePair;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import io.mosip.kernel.core.crypto.exception.InvalidDataException;
import io.mosip.kernel.core.crypto.exception.InvalidKeyException;
import io.mosip.kernel.core.crypto.exception.NullDataException;
import io.mosip.kernel.core.crypto.exception.NullKeyException;
import io.mosip.kernel.core.crypto.exception.NullMethodException;
import io.mosip.kernel.core.exception.BaseUncheckedException;
import io.mosip.kernel.core.keymanager.exception.KeystoreProcessingException;
import io.mosip.kernel.core.keymanager.exception.NoSuchSecurityProviderException;
import io.mosip.kernel.core.keymanager.model.CertificateEntry;
import io.mosip.kernel.core.keymanager.model.CertificateParameters;
import io.mosip.kernel.core.keymanager.spi.ECKeyStore;
import io.mosip.kernel.core.logger.spi.Logger;
import io.mosip.kernel.core.util.CryptoUtil;
import io.mosip.kernel.cryptomanager.util.CryptomanagerUtils;
import io.mosip.kernel.keygenerator.bouncycastle.KeyGenerator;
import io.mosip.kernel.keymanager.hsm.constant.KeymanagerErrorCode;
import io.mosip.kernel.keymanager.hsm.spi.AuthorityKeyStore;
import io.mosip.kernel.keymanager.hsm.util.AuthorityCertificateUtility;
import io.mosip.kernel.keymanager.hsm.util.CertificateUtility;
import io.mosip.kernel.keymanagerservice.constant.IACAKeyConstants;
import io.mosip.kernel.keymanagerservice.dto.AuthorityCertificateParameters;
import io.mosip.kernel.keymanagerservice.dto.IACACrlResponseDto;
import io.mosip.kernel.keymanagerservice.dto.RevokeIACAKeyRequestDto;
import io.mosip.kernel.keymanagerservice.dto.RevokeIACAKeyResponseDto;
import io.mosip.kernel.keymanagerservice.constant.RevocationReason;
import io.mosip.kernel.keymanagerservice.entity.CrlStore;
import io.mosip.kernel.keymanagerservice.entity.KeyRevocation;
import io.mosip.kernel.keymanager.hsm.util.AuthorityCrlUtility;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import io.mosip.kernel.keymanagerservice.constant.ECCurves;
import io.mosip.kernel.keymanagerservice.constant.KeyReferenceIdConsts;
import io.mosip.kernel.keymanagerservice.constant.KeymanagerConstant;
import io.mosip.kernel.keymanagerservice.constant.KeymanagerErrorConstant;
import io.mosip.kernel.keymanagerservice.entity.KeyAlias;
import io.mosip.kernel.keymanagerservice.entity.KeyPolicy;
import io.mosip.kernel.keymanagerservice.exception.CryptoException;
import io.mosip.kernel.keymanagerservice.exception.InvalidResponseObjectTypeException;
import io.mosip.kernel.keymanagerservice.exception.KeymanagerServiceException;
import io.mosip.kernel.keymanagerservice.exception.NoUniqueAliasException;
import io.mosip.kernel.keymanagerservice.helper.KeymanagerDBHelper;
import io.mosip.kernel.keymanagerservice.helper.SessionKeyDecryptorHelper;
import io.mosip.kernel.keymanagerservice.logger.KeymanagerLogger;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import io.mosip.kernel.keymanagerservice.util.KeymanagerUtil;
import io.mosip.kernel.keymanagerservice.validator.ECKeyPairGenRequestValidator;

/**
 * This class provides the implementation for the methods of KeymanagerService
 * interface.
 *
 * @author Dharmesh Khandelwal
 * @author Urvil Joshi
 * @author Srinivasan
 * @since 1.0.0
 *
 */
@Service
@Transactional
public class KeymanagerServiceImpl implements KeymanagerService {

    private static final String VALID_REFERENCE_ID_GETTING_KEY_ALIAS_WITH_REFERENCE_ID = "Valid reference Id. Getting key alias with referenceId";

    private static final String NOT_A_VALID_REFERENCE_ID_GETTING_KEY_ALIAS_WITHOUT_REFERENCE_ID = "Not a valid reference Id. Getting key alias without referenceId";

    private static final Logger LOGGER = KeymanagerLogger.getLogger(KeymanagerServiceImpl.class);

    @Value("${mosip.root.key.applicationid:ROOT}")
    private String rootKeyApplicationId;

    @Value("${mosip.sign-certificate-refid:SIGN}")
    private String certificateSignRefID;

    /**
     * The sign applicationid.
     */
    @Value("${mosip.sign.applicationid:KERNEL}")
    private String signApplicationid;

    @Value("${mosip.kernel.certificate.sign.algorithm:SHA256withRSA}")
    private String signAlgorithm;

    /**
     * The 1.1.3 no thumbprint support flag.
     */
    @Value("${mosip.kernel.keymanager.113nothumbprint.support:false}")
    private boolean noThumbprint;

    /**
     * Flag to generate and store Ed25519 key in real HSM.
     */
    @Value("${mosip.kernel.keymanager.ed25519.hsm.support.enabled:false}")
    private boolean ed25519SupportFlag;

    /**
     * Master Key generation algorithm
     */
    @Value("${mosip.kernel.keygenerator.asymmetric-algorithm-name:RSA}")
    private String masterKeyAlgorithm;

    /**
     * ECC algorithm curve name
     */
    @Value("${mosip.kernel.keygenerator.ecc-curve-name:SECP256R1}")
    private String eccCurve;

    /** IACA root country (ISO 18013-5), falls back to the global default country. */
    @Value("${mosip.kernel.keymanager.iaca.root.country:}")
    private String iacaRootCountry;

    /** IACA root state or province, optional; omitted from the subject when blank. */
    @Value("${mosip.kernel.keymanager.iaca.root.state-or-province:}")
    private String iacaRootState;

    /** Issuer alternative name (rfc822Name) of IACA and DS certificates. */
    @Value("${mosip.kernel.keymanager.iaca.issuer-alt-name.email:}")
    private String iacaIssuerAltNameEmail;

    /** Issuer alternative name (URI) of IACA and DS certificates. */
    @Value("${mosip.kernel.keymanager.iaca.issuer-alt-name.uri:}")
    private String iacaIssuerAltNameUri;

    /** Default common name of the IACA root, used when the request has none. */
    @Value("${mosip.kernel.keymanager.iaca.root.common-name:}")
    private String iacaRootCommonName;

    /** Default common name of the Document Signer certificates, used when the request has none. */
    @Value("${mosip.kernel.keymanager.iaca.ds.common-name:}")
    private String iacaDsCommonName;

    /** Validity of an issued IACA CRL in days (ISO 18013-5 allows at most 90). */
    @Value("${mosip.kernel.keymanager.iaca.crl.validity-days:7}")
    private int iacaCrlValidityDays;

    /** A stored CRL is reissued when its nextUpdate is closer than this many hours. */
    @Value("${mosip.kernel.keymanager.iaca.crl.refresh-before-hours:24}")
    private int iacaCrlRefreshBeforeHours;

    /** CRL distribution point URI of IACA and DS certificates. */
    @Value("${mosip.kernel.keymanager.iaca.crl-distribution-url:}")
    private String iacaCrlDistributionUrl;

    /**
     * keymanager version and supported algorithm Map
     */
    @Value("#{${mosip.kernel.keymanager.lib.support.encryption.algorithms.map:{'': 'BOTH'}}}")
    private Map<String, String> algorithmVersionMap = new HashMap<>();

    /**
     * Keystore instance to handles and store cryptographic keys.
     */
    @Autowired
    private ECKeyStore keyStore;

    /**
     * KeyGenerator instance to generate asymmetric key pairs
     */
    @Autowired
    private KeyGenerator keyGenerator;

    /**
     * Utility to generate Metadata
     */
    @Autowired
    KeymanagerUtil keymanagerUtil;

    /**
     * KeymanagerDBHelper instance to handle all DB operations
     */
    @Autowired
    private KeymanagerDBHelper dbHelper;

    /**
     * {@link CryptomanagerUtils} instance
     */
    @Autowired
    CryptomanagerUtils cryptomanagerUtil;

    @Autowired
    SessionKeyDecryptorHelper keyDecryptorHelper;

    @Autowired
    private ECKeyPairGenRequestValidator ecKeyPairGenRequestValidator;

    @Autowired
    SubjectAlternativeNamesHelper sanHelper;

    private static final Map<String, String> ecRefIdsAlgoNamesMap = new HashMap<>();

    static {
        ecRefIdsAlgoNamesMap.put(KeyReferenceIdConsts.EC_SECP256K1_SIGN.name(), ECCurves.SECP256K1.name());
        ecRefIdsAlgoNamesMap.put(KeyReferenceIdConsts.EC_SECP256R1_SIGN.name(), ECCurves.SECP256R1.name());
        ecRefIdsAlgoNamesMap.put(KeyReferenceIdConsts.ED25519_SIGN.name(), ECCurves.ED25519.name());
    }

    /**
     * Function to get Certificate from HSM. On first request for an applicationId
     * and duration, will create a new keypair.
     *
     * @param applicationId applicationId
     * @param timeStamp     timeStamp
     * @return {@link CertificateInfo} instance
     */
    @SuppressWarnings("unused")
    private CertificateInfo<X509Certificate> getCertificateFromHSM(String applicationId, LocalDateTime timeStamp, String referenceId) {
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, applicationId,
                KeymanagerConstant.GETPUBLICKEYHSM);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.TIMESTAMP, timeStamp.toString(),
                KeymanagerConstant.GETPUBLICKEYHSM);

        String alias = null;
        Optional<KeyPolicy> keyPolicy = dbHelper.getKeyPolicy(applicationId);
        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(applicationId, referenceId, timeStamp);
        List<KeyAlias> currentKeyAlias = keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);
        List<KeyAlias> keyAlias = keyAliasMap.get(KeymanagerConstant.KEYALIAS);

        if (keyAlias.isEmpty()) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.KEYALIAS, String.valueOf(keyAlias.size()),
                    "Initial Key generation process not completed.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorCode(),
                    KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorMessage());
        }
        X509Certificate x509Cert = null;
        if (currentKeyAlias.size() > 1) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()), "CurrentKeyAlias size more than one Throwing exception");
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        } else if (currentKeyAlias.size() == 1) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    currentKeyAlias.get(0).getAlias(), "CurrentKeyAlias size is one fetching keypair using this alias");
            KeyAlias fetchedKeyAlias = currentKeyAlias.get(0);
            alias = fetchedKeyAlias.getAlias();
            x509Cert = (X509Certificate) keyStore.getCertificate(alias);
        } else if (currentKeyAlias.isEmpty()) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()),
                    "CurrentKeyAlias size is zero. Will create new Keypair for this applicationId and timestamp");
            alias = UUID.randomUUID().toString();
            ImmutablePair<String, X509Certificate> immPair = generateKeyPairInHSM(alias, applicationId, referenceId, timeStamp, keyAlias);
            x509Cert = immPair.getRight();
        }
        return new CertificateInfo<>(alias, x509Cert);
    }

    private ImmutablePair<String, X509Certificate> generateKeyPairInHSM(String alias, String applicationId, String referenceId,
                                                                        LocalDateTime timeStamp, List<KeyAlias> keyAlias) {
        if (IACAKeyConstants.isAuthorityKey(applicationId, referenceId)) {
            return createAuthorityKey(alias, applicationId, referenceId, timeStamp, keyAlias, null);
        }
        LocalDateTime generationDateTime = timeStamp;
        LocalDateTime expiryDateTime = dbHelper.getExpiryPolicy(applicationId, generationDateTime, keyAlias);
        String rootKeyAlias = getRootKeyAlias(applicationId, timeStamp);
        X500Principal latestCertPrincipal = getLatestCertPrincipal(keyAlias);
        CertificateParameters certParams;
        if (sanHelper.hasSANappIdAndRefId(applicationId, referenceId)) {
            Map<String, String> altNamesMap = keymanagerUtil.getSanValues(applicationId, referenceId);
            certParams = keymanagerUtil.getCertificateParametersIncludeSAN(latestCertPrincipal, generationDateTime, expiryDateTime, altNamesMap);
        } else {
            certParams = keymanagerUtil.getCertificateParameters(latestCertPrincipal, generationDateTime, expiryDateTime);
        }

        if (keymanagerUtil.isValidReferenceId(referenceId) &&
                (Arrays.stream(KeyReferenceIdConsts.values()).anyMatch((rId) -> rId.name().equals(referenceId)))) {
            if (referenceId.equals(KeyReferenceIdConsts.EC_SECP256K1_SIGN.name()) ||
                    referenceId.equals(KeyReferenceIdConsts.EC_SECP256R1_SIGN.name()) ||
                    (referenceId.equals(KeyReferenceIdConsts.ED25519_SIGN.name()) && ed25519SupportFlag)) {
                keyStore.generateAndStoreAsymmetricKey(alias, rootKeyAlias, certParams, ecRefIdsAlgoNamesMap.get(referenceId).toLowerCase());
            } else if (referenceId.equals(KeyReferenceIdConsts.ED25519_SIGN.name())) {
                Object[] ed25519KeyDetailsArr = generateEd25519KeyPairDetails(applicationId, referenceId, timeStamp, keyAlias);
                X509Certificate x509Certificate = (X509Certificate) ed25519KeyDetailsArr[1];
                String uniqueIdentifier = (String) ed25519KeyDetailsArr[2];
                return ImmutablePair.of(uniqueIdentifier, x509Certificate);
            }
        } else {
            if (!masterKeyAlgorithm.trim().equals(KeymanagerConstant.RSA)) {
                // X25519_ENC_KEY wraps base keys for Ed25519 setups; regenerate it as X25519, not with eccCurve (Ed25519).
                keyStore.generateAndStoreAsymmetricKey(alias, rootKeyAlias, certParams,
                        KeymanagerConstant.X25519_ENC_KEY_REF_ID.equals(referenceId) ? KeymanagerConstant.X25519_KEY_TYPE : eccCurve);
            } else {
                keyStore.generateAndStoreAsymmetricKey(alias, rootKeyAlias, certParams);
            }
        }
        X509Certificate x509Cert = (X509Certificate) keyStore.getCertificate(alias);
        String certThumbprint = cryptomanagerUtil.getCertificateThumbprintInHex(x509Cert);
        String uniqueValue = applicationId + KeymanagerConstant.UNDER_SCORE + referenceId + KeymanagerConstant.UNDER_SCORE +
                timeStamp.format(KeymanagerConstant.DATE_FORMATTER);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                "Unique Value formatter: " + uniqueValue);
        String uniqueIdentifier = keymanagerUtil.getUniqueIdentifier(uniqueValue);
        dbHelper.storeKeyInAlias(applicationId, generationDateTime, referenceId, alias, expiryDateTime, certThumbprint, uniqueIdentifier);
        ImmutablePair<String, X509Certificate> immPair = ImmutablePair.of(uniqueIdentifier, x509Cert);
        return immPair;
    }


    private X500Principal getLatestCertPrincipal(List<KeyAlias> keyAlias) {
        KeyAlias latestKeyAlias = keyAlias.get(0);
        String alias = latestKeyAlias.getAlias();
        X509Certificate signCert = (X509Certificate) keyStore.getCertificate(alias);
        return signCert.getSubjectX500Principal();
    }

    /**
     * Function to get public key from DB store. On first request for an
     * applicationId, referenceId and duration, will create a new keypair.
     *
     * @param applicationId applicationId
     * @param timeStamp     timeStamp
     * @param referenceId   referenceId
     * @return {@link PublicKeyResponse} instance
     */
    @SuppressWarnings("unused")
    private CertificateInfo<X509Certificate> getCertificateFromDBStore(String applicationId, LocalDateTime timeStamp,
                                                                       String referenceId, boolean isSignKey) {
        if (IACAKeyConstants.isAuthorityKey(applicationId, referenceId) && !isAuthorityKeyInDBStore(referenceId)) {
            // Authority (IACA/DS) keys live in the HSM keystore, except Ed25519 DS keys when the HSM has no Ed25519 support.
            return getCertificateFromHSM(applicationId, timeStamp, referenceId);
        }
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, applicationId,
                KeymanagerConstant.GETPUBLICKEYDB);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.TIMESTAMP, timeStamp.toString(),
                KeymanagerConstant.GETPUBLICKEYDB);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.REFERENCEID, referenceId,
                KeymanagerConstant.GETPUBLICKEYDB);

        String alias = null;
        X509Certificate x509Cert = null;

        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(applicationId, referenceId, timeStamp);
        List<KeyAlias> currentKeyAlias = keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);

        if (currentKeyAlias.size() > 1) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()), "CurrentKeyAlias size more than one. Throwing exception");
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        } else if (currentKeyAlias.size() == 1) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    currentKeyAlias.get(0).getAlias(),
                    "CurrentKeyAlias size is one. Will fetch keypair using this alias");
            Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper
                    .getKeyStoreFromDB(currentKeyAlias.get(0).getAlias());
            if (!keyFromDBStore.isPresent()) {
                LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.KEYFROMDB, KeymanagerConstant.EMPTY,
                        "Key in DBStore does not exist for this alias. Throwing exception");
                throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                        KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
            } else {
                LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.KEYFROMDB,
                        currentKeyAlias.get(0).getAlias(),
                        "Key in DBStore exists for this alias. Fetching Certificate.");
                KeyAlias fetchedKeyAlias = currentKeyAlias.get(0);
                alias = fetchedKeyAlias.getAlias();
                String certificateData = keyFromDBStore.get().getCertificateData();
                x509Cert = (X509Certificate) keymanagerUtil.convertToCertificate(certificateData);
            }
        } else if (currentKeyAlias.isEmpty()) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()),
                    "CurrentKeyAlias size is zero. Will create new Keypair for this applicationId, referenceId and timestamp");
            List<KeyAlias> keyAlias = keyAliasMap.get(KeymanagerConstant.KEYALIAS);
            if (!keyAlias.isEmpty()) {
                keyAlias.forEach(innerAlias -> {
                    String ksAlias = innerAlias.getAlias();
                    Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper.getKeyStoreFromDB(ksAlias);
                    String masterKeyAlias = keyFromDBStore.get().getMasterAlias();
                    String privateKeyObj = keyFromDBStore.get().getPrivateKey();

                    if (ksAlias.equals(masterKeyAlias) || privateKeyObj.equals(KeymanagerConstant.KS_PK_NA)) {
                        LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, null,
                                "Not Allowed to generate New Key Pair for other domains (Partner Certificate might have expired).");
                        throw new KeymanagerServiceException(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorCode(),
                                String.format(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorMessage(), "other domains, partner Certificate expired"));
                    }
                });
            }
            if (applicationId.equalsIgnoreCase(KeymanagerConstant.ROOT)) {
                LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, null,
                        "Not Allowed to generate Base Key for Root Key.");
                throw new KeymanagerServiceException(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorCode(),
                        String.format(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorMessage(), "Root Key"));
            }
            if (applicationId.equalsIgnoreCase(KeymanagerConstant.KERNEL_APP_ID)) {
                LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.KERNEL_APP_ID, null,
                        "Not Allowed to generate Base Key for Kernel App Id.");
                throw new KeymanagerServiceException(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorCode(),
                        String.format(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorMessage(), "Kernel App Id"));
            }
            if (applicationId.equalsIgnoreCase(KeymanagerConstant.PARTNER_APP_ID)) {
                LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.KERNEL_APP_ID, null,
                        "Not Allowed to generate Keys for PARTNER App Id.");
                throw new KeymanagerServiceException(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorCode(),
                        String.format(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorMessage(), "Partner App Id"));
            }
            if (referenceId.equals(KeyReferenceIdConsts.ED25519_SIGN.name()) && !isSignKey) {
                LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.KERNEL_APP_ID, null,
                        "Not Allowed to generate Keys for Signature key Ed25519 Algorithm.");
                throw new KeymanagerServiceException(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorCode(),
                        String.format(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorMessage(), "Ed25519 Signature Key"));
            }
            Optional<KeyPolicy> keyPolicy = dbHelper.getKeyPolicy(applicationId);
            String encryptedPrivateKey;
            alias = UUID.randomUUID().toString();
            KeyPair keypair = null;

            CertificateInfo<X509Certificate> certInfo;
			if (referenceId.equals(KeyReferenceIdConsts.ED25519_SIGN.name()) && isSignKey) {
				keypair = keyGenerator.getEd25519KeyPair();
				certInfo = eccCurve.equals(KeymanagerConstant.ED25519_KEY_TYPE)
						? getCertificateFromHSM(applicationId, timeStamp, KeymanagerConstant.X25519_ENC_KEY_REF_ID)
						: getCertificateFromHSM(applicationId, timeStamp, KeymanagerConstant.EMPTY);
			} else if (!masterKeyAlgorithm.equals(KeymanagerConstant.RSA)) {
				keypair = eccCurve.equals(KeymanagerConstant.ED25519_KEY_TYPE)
						? keyGenerator.getX25519KeyPair() : keyGenerator.getECKeyPair();
				certInfo = eccCurve.equals(KeymanagerConstant.ED25519_KEY_TYPE)
						? getCertificateFromHSM(applicationId, timeStamp, KeymanagerConstant.X25519_ENC_KEY_REF_ID)
						: getCertificateFromHSM(applicationId, timeStamp, KeymanagerConstant.EMPTY);
            } else {
                keypair = keyGenerator.getAsymmetricKey();
                certInfo = getCertificateFromHSM(applicationId, timeStamp, KeymanagerConstant.EMPTY);
            }
            PrivateKey privateKey = keypair.getPrivate();
            /**
             * Will get application's master key information from HSM. On first request for
             * an applicationId and duration, will create a new keypair.
             */
            X509Certificate hsmX509Cert = certInfo.getCertificate();
            PublicKey masterPublicKey = hsmX509Cert.getPublicKey();

            String masterAlias = certInfo.getAlias();
            LocalDateTime generationDateTime = timeStamp;
            LocalDateTime expiryDateTime = dbHelper.getExpiryPolicy(applicationId, generationDateTime, keyAliasMap.get(KeymanagerConstant.KEYALIAS));
            /**
             * Before storing a keypair in db, will first encrypt its private key with
             * application's master public key from softhsm's/HSM's keystore
             */
            try {
                encryptedPrivateKey = CryptoUtil.encodeToURLSafeBase64(keymanagerUtil.encryptKey(privateKey, masterPublicKey));
            } catch (InvalidDataException | InvalidKeyException | NullDataException | NullKeyException
                     | NullMethodException e) {
                throw new CryptoException(KeymanagerErrorConstant.CRYPTO_EXCEPTION.getErrorCode(),
                        KeymanagerErrorConstant.CRYPTO_EXCEPTION.getErrorMessage() + e.getErrorText());
            }
			PrivateKeyEntry signKeyEntry;
			if (masterPublicKey.getAlgorithm().equals(KeymanagerConstant.X25519_KEY_TYPE)
					|| masterPublicKey.getAlgorithm().equals(KeymanagerConstant.XDH_ALGORITHM)) {
				CertificateInfo<X509Certificate> ed25519CertInfo = getCertificateFromHSM(applicationId, timeStamp,
						KeymanagerConstant.EMPTY);
				signKeyEntry = keyStore.getAsymmetricKey(ed25519CertInfo.getAlias());
			} else {
				signKeyEntry = keyStore.getAsymmetricKey(masterAlias);
			}
            PrivateKey signPrivateKey = signKeyEntry.getPrivateKey();
            X509Certificate signCert = (X509Certificate) signKeyEntry.getCertificate();
            X500Principal signerPrincipal = signCert.getSubjectX500Principal();

            CertificateParameters certParams;
            if (sanHelper.hasSANappIdAndRefId(applicationId, referenceId)) {
                Map<String, String> altNamesMap = keymanagerUtil.getSanValues(applicationId, referenceId);
                certParams = keymanagerUtil.getCertificateParametersIncludeSAN(signerPrincipal, generationDateTime, expiryDateTime, altNamesMap);
            } else {
                certParams = keymanagerUtil.getCertificateParameters(signerPrincipal, generationDateTime, expiryDateTime);
            }
            certParams.setCommonName(applicationId + "-" + referenceId);
            x509Cert = (X509Certificate) CertificateUtility.generateX509Certificate(signPrivateKey, keypair.getPublic(),
                    certParams, signerPrincipal, signAlgorithm, keyStore.getKeystoreProviderName(), KeymanagerConstant.ENCRYPTION_KEY);
            String certificateData = keymanagerUtil.getPEMFormatedData(x509Cert);
            dbHelper.storeKeyInDBStore(alias, masterAlias, certificateData, encryptedPrivateKey);
            String certThumbprint = cryptomanagerUtil.getCertificateThumbprintInHex(x509Cert);
            String uniqueValue = applicationId + KeymanagerConstant.UNDER_SCORE + referenceId + KeymanagerConstant.UNDER_SCORE +
                    timeStamp.format(KeymanagerConstant.DATE_FORMATTER);
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Unique Value formatter: " + uniqueValue);
            String uniqueIdentifier = keymanagerUtil.getUniqueIdentifier(uniqueValue);
            dbHelper.storeKeyInAlias(applicationId, generationDateTime, referenceId, alias, expiryDateTime, certThumbprint, uniqueIdentifier);
            keymanagerUtil.destoryKey(privateKey);
        }
        return new CertificateInfo<>(alias, x509Cert);
    }

    /*
     * (non-Javadoc)
     *
     * @see
     * io.mosip.kernel.keymanager.service.KeymanagerService#decryptSymmetricKey(java
     * .lang.String, java.time.LocalDateTime, java.util.Optional, byte[])
     */
    @Override
    public SymmetricKeyResponseDto decryptSymmetricKey(SymmetricKeyRequestDto symmetricKeyRequestDto) {
        return keyDecryptorHelper.decryptSessionKey(symmetricKeyRequestDto);
    }

    @Override
    public SignatureCertificate getSignatureCertificate(String applicationId, Optional<String> referenceId,
                                                        String timestamp) {
        return getSigningCertificate(applicationId, referenceId, timestamp, true);
    }

    private SignatureCertificate getSigningCertificate(String applicationId, Optional<String> referenceId,
                                                       String timestamp, boolean isPrivateRequired) {
        String alias = null;
        List<KeyAlias> currentKeyAlias = null;
        Map<String, List<KeyAlias>> keyAliasMap = null;
        LocalDateTime generationDateTime = null;
        LocalDateTime expiryDateTime = null;
        CertificateEntry<X509Certificate, PrivateKey> certificateEntry = null;
        LocalDateTime localDateTimeStamp = DateUtils2.getUTCCurrentDateTime();
        String refId = null;
        String uniqueIdentifier = null;
        if (!referenceId.isPresent() || referenceId.get().trim().isEmpty()) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    NOT_A_VALID_REFERENCE_ID_GETTING_KEY_ALIAS_WITHOUT_REFERENCE_ID);
            keyAliasMap = dbHelper.getKeyAliases(applicationId, KeymanagerConstant.EMPTY, localDateTimeStamp);
            refId = KeymanagerConstant.EMPTY;
        } else if (applicationId.equalsIgnoreCase(signApplicationid) && referenceId.isPresent()
                && referenceId.get().equals(certificateSignRefID)) {
            LOGGER.info(KeymanagerConstant.SESSIONID, applicationId, referenceId.get(),
                    VALID_REFERENCE_ID_GETTING_KEY_ALIAS_WITH_REFERENCE_ID);
            keyAliasMap = dbHelper.getKeyAliases(applicationId, referenceId.get(), localDateTimeStamp);
            refId = referenceId.get();
        } else if (referenceId.isPresent() &&
                (Arrays.stream(KeyReferenceIdConsts.values()).anyMatch((rId) -> rId.name().equals(referenceId.get())))) {
            LOGGER.info(KeymanagerConstant.SESSIONID, applicationId, referenceId.get(),
                    VALID_REFERENCE_ID_GETTING_KEY_ALIAS_WITH_REFERENCE_ID);
            keyAliasMap = dbHelper.getKeyAliases(applicationId, referenceId.get(), localDateTimeStamp);
            refId = referenceId.get();
        } else {
            LOGGER.error(KeymanagerConstant.SESSIONID, applicationId, referenceId.get(),
                    "Signing operation not allowed for the provided application Id & reference Id.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.NOT_VALID_SIGNATURE_KEY.getErrorCode(),
                    KeymanagerErrorConstant.NOT_VALID_SIGNATURE_KEY.getErrorMessage());
        }
        List<KeyAlias> keyAlias = keyAliasMap.get(KeymanagerConstant.KEYALIAS);
        currentKeyAlias = keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);

        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                "current Key Alias: " + currentKeyAlias.toString() + "applicatio Id: " + applicationId + "and reference Id:" + refId);
        if (currentKeyAlias.size() > 1) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()), "CurrentKeyAlias size more than one. Throwing exception");
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        } else if (currentKeyAlias.size() == 1) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    currentKeyAlias.get(0).getAlias(),
                    "CurrentKeyAlias size is one. Will fetch keypair using this alias");
            KeyAlias fetchedKeyAlias = currentKeyAlias.get(0);
            alias = fetchedKeyAlias.getAlias();
            // @TODO Not Sure why always check the existing HSM only. We need to get more details from team.
            // Expecting the signature key to be always in HSM.
            if (!refId.equals("ED25519_SIGN")) {
                LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                        "Get the certificate Entry for alias: " + alias);
                certificateEntry = getCertificateEntry(alias, isPrivateRequired);
                LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                        "Found Certificate Entry");
            } else {
                LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                        "Getting Keystore from db store for alias: " + alias);
                Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper.getKeyStoreFromDB(alias);
                Object[] keyDetailsArr = getKeyDetails(keyFromDBStore, alias);
                LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                        "Found Certificate Entry");
                certificateEntry = new CertificateEntry<X509Certificate, PrivateKey>(new X509Certificate[]
                        {(X509Certificate) keyDetailsArr[1]}, (PrivateKey) keyDetailsArr[0]);
            }
            generationDateTime = fetchedKeyAlias.getKeyGenerationTime();
            expiryDateTime = fetchedKeyAlias.getKeyExpiryTime();
            uniqueIdentifier = fetchedKeyAlias.getUniqueIdentifier();
        } else if (currentKeyAlias.isEmpty() && keyAlias.size() > 0) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.KEYALIAS,
                    keyAlias.get(0).getAlias(),
                    "CurrentKeyAlias size is zero. Key got expired, generating new keypair using this App Id & Ref Id");
            if (referenceId.get().equalsIgnoreCase(KeyReferenceIdConsts.ED25519_SIGN.name()) && !ed25519SupportFlag) {
                Object[] ed2559KeyDetailsArr = generateEd25519KeyPairDetails(applicationId, referenceId.get(), localDateTimeStamp, keyAlias);
                certificateEntry = new CertificateEntry<X509Certificate, PrivateKey>(new X509Certificate[]
                        {(X509Certificate) ed2559KeyDetailsArr[1]}, (PrivateKey) ed2559KeyDetailsArr[0]);
                generationDateTime = localDateTimeStamp;
                expiryDateTime = dbHelper.getExpiryPolicy(applicationId, generationDateTime, keyAlias);
                uniqueIdentifier = ed2559KeyDetailsArr[2].toString();
            } else {
                // This will generate the new key in HSM.
                alias = UUID.randomUUID().toString();
                ImmutablePair<String, X509Certificate> immPair = generateKeyPairInHSM(alias, applicationId, refId, localDateTimeStamp, keyAlias);
                certificateEntry = getCertificateEntry(alias, isPrivateRequired);
                generationDateTime = localDateTimeStamp;
                expiryDateTime = dbHelper.getExpiryPolicy(applicationId, generationDateTime, keyAlias);
                uniqueIdentifier = immPair.getLeft();
            }
        } else {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.KEYALIAS, String.valueOf(keyAlias.size()),
                    "Initial Key generation process not completed.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorCode(),
                    KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorMessage());
        }
        String providerName = keyStore.getKeystoreProviderName();
        return new SignatureCertificate(alias, certificateEntry, generationDateTime, expiryDateTime, providerName, uniqueIdentifier);
    }

    private CertificateEntry<X509Certificate, PrivateKey> getCertificateEntry(String alias, boolean isPrivateRequired) {
        BaseUncheckedException exception = null;
        try {
            PrivateKeyEntry privateKeyEntry = keyStore.getAsymmetricKey(alias);
            return new CertificateEntry<>((X509Certificate[]) privateKeyEntry.getCertificateChain(),
                    privateKeyEntry.getPrivateKey());
        } catch (KeystoreProcessingException | NoSuchSecurityProviderException kpe) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS, "Error",
                    "Key Not found in HSM, keystore might have loaded as offline." + kpe.getMessage());
            exception = kpe;
        }
        if (!isPrivateRequired) {
            Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper.getKeyStoreFromDB(alias);
            if (!keyFromDBStore.isPresent()) {
                LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS, KeymanagerConstant.EMPTY,
                        "Certificate Not found in keystore table.");
                throw new KeymanagerServiceException(KeymanagerErrorConstant.CERTIFICATE_NOT_FOUND.getErrorCode(),
                        KeymanagerErrorConstant.CERTIFICATE_NOT_FOUND.getErrorMessage());
            }
            String certificateData = keyFromDBStore.get().getCertificateData();
            X509Certificate reqX509Cert = (X509Certificate) keymanagerUtil.convertToCertificate(certificateData);
            return new CertificateEntry<>(new X509Certificate[]{reqX509Cert}, null);
        }
        throw exception;
    }

    @Override
    public PublicKeyResponse<String> getSignPublicKey(String applicationId, String timestamp,
                                                      Optional<String> referenceId) {
        // Ignoring the input timestamp and considering current system time to check the key expiry.
        String localDateTimeStamp = DateUtils2.getUTCCurrentDateTimeString(); //keymanagerUtil.parseToLocalDateTime(timeStamp);

        SignatureCertificate certificateResponse = getSigningCertificate(applicationId, referenceId, localDateTimeStamp, false);
        return new PublicKeyResponse<>(certificateResponse.getAlias(),
                CryptoUtil.encodeToURLSafeBase64(certificateResponse.getCertificateEntry().getChain()[0].getPublicKey().getEncoded()),
                certificateResponse.getIssuedAt(), certificateResponse.getExpiryAt());
    }

    @Override
    public KeyPairGenerateResponseDto generateMasterKey(String responseObjectType, KeyPairGenerateRequestDto request) {

        String applicationId = request.getApplicationId();
        String refId = request.getReferenceId() == null ? KeymanagerConstant.EMPTY : KeymanagerUtil.getTrimmedValue(request.getReferenceId());
        Boolean forceFlag = request.getForce() == null ? Boolean.FALSE : request.getForce();

        Optional<KeyPolicy> keyPolicy = dbHelper.getKeyPolicy(applicationId);
        // Need to check with Team whether we need to check this condition..
        if (keymanagerUtil.isValidReferenceId(refId) &&
                ((refId.equals(certificateSignRefID) && !applicationId.equals(signApplicationid)) ||
                        (!refId.equals(certificateSignRefID)))) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.KEYPOLICY, keyPolicy.toString(),
                    "Reference Id not supported for the provided application Id.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.REFERENCE_ID_NOT_SUPPORTED.getErrorCode(),
                    KeymanagerErrorConstant.REFERENCE_ID_NOT_SUPPORTED.getErrorMessage());
        }

        if (!keymanagerUtil.isValidResponseType(responseObjectType)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, "Response Object Type", null,
                    "Invalid Response Object type provided for the key generation request.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode(),
                    KeymanagerErrorConstant.INVALID_REQUEST.getErrorMessage());
        }

        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, KeymanagerConstant.EMPTY,
                KeymanagerConstant.REQUEST_FOR_MASTER_KEY_GENERATION);
        return generateKey(responseObjectType, applicationId, refId, forceFlag, request);
    }

    private KeyPairGenerateResponseDto generateKey(String responseObjectType, String appId, String refId,
                                                   Boolean forceFlag, KeyPairGenerateRequestDto request) {

        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                "Generate Key for application ID: " + appId + ", RefId: " + refId + ", force flag: " + forceFlag.toString());
        LocalDateTime timestamp = DateUtils2.getUTCCurrentDateTime();
        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(appId, refId, timestamp);
        List<KeyAlias> currentKeyAlias = keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);
        if (forceFlag) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                    "Force Flag is True, invalidating all the existing keys and generating new key pair.");
            LocalDateTime expireTime = timestamp.minusMinutes(1L);
            currentKeyAlias.forEach(alias -> {
                dbHelper.storeKeyInAlias(appId, alias.getKeyGenerationTime(), refId, alias.getAlias(),
                        expireTime, alias.getCertThumbprint(), alias.getUniqueIdentifier());
            });
            return generateAndBuildResponse(responseObjectType, appId, refId, timestamp, keyAliasMap, request);
        }

        if (currentKeyAlias.size() > 1) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()), "CurrentKeyAlias size more than one");
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        } else if (currentKeyAlias.isEmpty()) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()),
                    "CurrentKeyAlias size is zero. Will create new Keypair for this applicationId and timestamp");
            return generateAndBuildResponse(responseObjectType, appId, refId, timestamp, keyAliasMap, request);
        }
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                String.valueOf(currentKeyAlias.size()),
                "key details present in DB" + currentKeyAlias.get(0));
        KeyAlias fetchedKeyAlias = currentKeyAlias.get(0);
        //X509Certificate x509Cert = (X509Certificate) keyStore.getCertificate(fetchedKeyAlias.getAlias());
        return buildResponseObject(responseObjectType, appId, refId, timestamp, fetchedKeyAlias.getAlias(),
                fetchedKeyAlias.getKeyGenerationTime(), fetchedKeyAlias.getKeyExpiryTime(), request, null);
    }

    private KeyPairGenerateResponseDto generateAndBuildResponse(String responseObjectType, String appId, String refId,
                                                                LocalDateTime timestamp, Map<String, List<KeyAlias>> keyAliasMap, KeyPairGenerateRequestDto request) {

        if (IACAKeyConstants.isAuthorityKey(appId, refId)) {
            return generateAuthorityAndBuildResponse(responseObjectType, appId, refId, timestamp, keyAliasMap, request);
        }
        String alias = UUID.randomUUID().toString();
        LocalDateTime generationDateTime = timestamp;
        LocalDateTime expiryDateTime = dbHelper.getExpiryPolicy(appId, generationDateTime, keyAliasMap.get(KeymanagerConstant.KEYALIAS));
        String rootKeyAlias = getRootKeyAlias(appId, timestamp);
        CertificateParameters certParams;
        if (sanHelper.hasSANappIdAndRefId(appId, refId)) {
            Map<String, String> altNamesMap = keymanagerUtil.getSanValues(appId, refId);
            certParams = keymanagerUtil.getCertificateParametersIncludeSAN(request, generationDateTime, expiryDateTime, appId, altNamesMap);
        } else {
            certParams = keymanagerUtil.getCertificateParameters(request, generationDateTime, expiryDateTime, appId);
        }
        //keyStore.generateAndStoreAsymmetricKey(alias, rootKeyAlias, certParams);
		CertificateInfo<X509Certificate> certificateInfo = generateAndStoreAsymmetricKey(alias, rootKeyAlias, certParams, request, generationDateTime, expiryDateTime, keyAliasMap);
		String algorithmName = certificateInfo.getCertificate().getPublicKey().getAlgorithm();
		if (!appId.equals(KeymanagerConstant.ROOT) && !refId.equals(KeyReferenceIdConsts.ED25519_SIGN.name())
				&& (algorithmName.equals(KeymanagerConstant.ED25519_KEY_TYPE)
						|| algorithmName.equals(KeymanagerConstant.EDDSA_KEY_TYPE))) {
			KeyPairGenerateRequestDto x25519Request = new KeyPairGenerateRequestDto();
			x25519Request.setApplicationId(request.getApplicationId());
			x25519Request.setReferenceId(KeymanagerConstant.X25519_ENC_KEY_REF_ID);
			x25519Request.setForce(request.getForce());
			generateAndStoreAsymmetricKey(UUID.randomUUID().toString(), rootKeyAlias, certParams, x25519Request,
					generationDateTime, expiryDateTime, keyAliasMap);
		}
		return buildResponseObject(responseObjectType, appId, refId, timestamp, certificateInfo.getAlias(), generationDateTime,
                expiryDateTime, request, certificateInfo.getCertificate());
    }

    @Override
    public KeyPairGenerateResponseDto generateIACAKey(String responseObjectType, KeyPairGenerateRequestDto request) {
        String appId = request.getApplicationId() == null ? KeymanagerConstant.EMPTY
                : KeymanagerUtil.getTrimmedValue(request.getApplicationId());
        String refId = request.getReferenceId() == null ? KeymanagerConstant.EMPTY
                : KeymanagerUtil.getTrimmedValue(request.getReferenceId());
        boolean forceFlag = request.getForce() != null && request.getForce();

        if (!IACAKeyConstants.isAuthorityKey(appId, refId)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                    "Application Id and Reference Id is not allowed for IACA key generation.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.REFERENCE_ID_NOT_SUPPORTED.getErrorCode(),
                    KeymanagerErrorConstant.REFERENCE_ID_NOT_SUPPORTED.getErrorMessage());
        }
        if (!keymanagerUtil.isValidResponseType(responseObjectType)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, "Response Object Type", null,
                    "Invalid Response Object type provided for the IACA key generation request.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode(),
                    KeymanagerErrorConstant.INVALID_REQUEST.getErrorMessage());
        }
        request.setApplicationId(appId);
        request.setReferenceId(refId);

        LocalDateTime timestamp = DateUtils2.getUTCCurrentDateTime();
        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(appId, refId, timestamp);
        List<KeyAlias> currentKeyAlias = keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);
        if (forceFlag) {
            LocalDateTime expireTime = timestamp.minusMinutes(1L);
            currentKeyAlias.forEach(alias -> dbHelper.storeKeyInAlias(appId, alias.getKeyGenerationTime(), refId,
                    alias.getAlias(), expireTime, alias.getCertThumbprint(), alias.getUniqueIdentifier()));
            return generateAuthorityAndBuildResponse(responseObjectType, appId, refId, timestamp, keyAliasMap, request);
        }
        if (currentKeyAlias.size() > 1) {
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        } else if (currentKeyAlias.isEmpty()) {
            return generateAuthorityAndBuildResponse(responseObjectType, appId, refId, timestamp, keyAliasMap, request);
        }
        KeyAlias existing = currentKeyAlias.get(0);
        return buildResponseObject(responseObjectType, appId, refId, timestamp, existing.getAlias(),
                existing.getKeyGenerationTime(), existing.getKeyExpiryTime(), request, null);
    }

    @Override
    public RevokeIACAKeyResponseDto revokeIACAKey(RevokeIACAKeyRequestDto request) {
        String appId = request.getApplicationId() == null ? KeymanagerConstant.EMPTY
                : KeymanagerUtil.getTrimmedValue(request.getApplicationId());
        String refId = request.getReferenceId() == null ? KeymanagerConstant.EMPTY
                : KeymanagerUtil.getTrimmedValue(request.getReferenceId());
        boolean autoGen = request.getAutoGenNewKey() != null && request.getAutoGenNewKey();

        if (!IACAKeyConstants.isAuthorityKey(appId, refId)) {
            throw new KeymanagerServiceException(KeymanagerErrorConstant.REFERENCE_ID_NOT_SUPPORTED.getErrorCode(),
                    KeymanagerErrorConstant.REFERENCE_ID_NOT_SUPPORTED.getErrorMessage());
        }
        RevocationReason reason;
        try {
            reason = RevocationReason.fromName(request.getReasonCode());
        } catch (IllegalArgumentException e) {
            throw new KeymanagerServiceException(KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode(),
                    KeymanagerErrorConstant.INVALID_REQUEST.getErrorMessage() + " Unsupported reasonCode.");
        }

        LocalDateTime timestamp = DateUtils2.getUTCCurrentDateTime();
        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(appId, refId, timestamp);
        List<KeyAlias> currentKeyAlias = keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);
        if (currentKeyAlias.size() != 1) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()), "Exactly one current key is required to revoke.");
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        }

        KeyAlias current = currentKeyAlias.get(0);
        X509Certificate revokedCert = getAuthorityCertificate(current.getAlias());
        expireKeyAlias(current, timestamp);
        recordRevocation(current, revokedCert, reason, timestamp);

        if (IACAKeyConstants.isIACARoot(appId, refId)) {
            // Document Signer keys that chain to the revoked root are revoked with it.
            String rootKeyId = AuthorityCrlUtility.getSubjectKeyIdHex(revokedCert);
            for (String dsRef : IACAKeyConstants.getDocumentSignerReferenceIds()) {
                Map<String, List<KeyAlias>> dsMap = dbHelper.getKeyAliases(IACAKeyConstants.CERTIFY_ISO_MDL_APP_ID,
                        dsRef, timestamp);
                for (KeyAlias ds : dsMap.get(KeymanagerConstant.CURRENTKEYALIAS)) {
                    X509Certificate dsCert = getAuthorityCertificate(ds.getAlias());
                    if (rootKeyId.equals(AuthorityCrlUtility.getAuthorityKeyIdHex(dsCert))) {
                        expireKeyAlias(ds, timestamp);
                        recordRevocation(ds, dsCert, reason, timestamp);
                    }
                }
            }
        }

        RevokeIACAKeyResponseDto response = new RevokeIACAKeyResponseDto();
        response.setStatus(KeymanagerConstant.KEY_REVOKED);
        response.setRevokedCertificateSerialNumber(revokedCert.getSerialNumber().toString(16).toUpperCase());
        response.setTimestamp(timestamp);
        if (autoGen) {
            KeyPairGenerateRequestDto genRequest = new KeyPairGenerateRequestDto();
            genRequest.setApplicationId(appId);
            genRequest.setReferenceId(refId);
            genRequest.setForce(Boolean.FALSE);
            Map<String, List<KeyAlias>> freshMap = dbHelper.getKeyAliases(appId, refId, timestamp);
            response.setCertificate(generateAuthorityAndBuildResponse(KeymanagerConstant.REQUEST_TYPE_CERTIFICATE,
                    appId, refId, timestamp, freshMap, genRequest).getCertificate());
        }
        return response;
    }

    private void expireKeyAlias(KeyAlias keyAlias, LocalDateTime timestamp) {
        dbHelper.storeKeyInAlias(keyAlias.getApplicationId(), keyAlias.getKeyGenerationTime(),
                keyAlias.getReferenceId(), keyAlias.getAlias(), timestamp.minusMinutes(1L),
                keyAlias.getCertThumbprint(), keyAlias.getUniqueIdentifier());
    }

    private void recordRevocation(KeyAlias keyAlias, X509Certificate cert, RevocationReason reason,
            LocalDateTime timestamp) {
        dbHelper.storeRevokedKey(keyAlias.getAlias(), keyAlias.getApplicationId(), keyAlias.getReferenceId(),
                cert.getSerialNumber().toString(16).toUpperCase(), keyAlias.getCertThumbprint(),
                AuthorityCrlUtility.getAuthorityKeyIdHex(cert), timestamp, reason.getCode());
    }

    /** Certificate of an authority key held in the HSM keystore or, for wrapped Ed25519 keys, in the DB key store. */
    private X509Certificate getAuthorityCertificate(String alias) {
        Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> fromDb = dbHelper.getKeyStoreFromDB(alias);
        if (fromDb != null && fromDb.isPresent()) {
            return (X509Certificate) keymanagerUtil.convertToCertificate(fromDb.get().getCertificateData());
        }
        return (X509Certificate) keyStore.getCertificate(alias);
    }

    @Override
    public IACACrlResponseDto getIACACrl() {
        if (iacaCrlValidityDays < 1 || iacaCrlValidityDays > 90) {
            throw invalidIacaConfig("mosip.kernel.keymanager.iaca.crl.validity-days must be between 1 and 90.");
        }
        LocalDateTime timestamp = DateUtils2.getUTCCurrentDateTime();
        Map<String, List<KeyAlias>> rootMap = dbHelper.getKeyAliases(IACAKeyConstants.IACA_ROOT_APP_ID,
                KeymanagerConstant.EMPTY, timestamp);
        if (rootMap.get(KeymanagerConstant.KEYALIAS).isEmpty()) {
            throw new KeymanagerServiceException(KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorCode(),
                    KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorMessage());
        }
        List<KeyAlias> currentRoot = rootMap.get(KeymanagerConstant.CURRENTKEYALIAS);
        if (currentRoot.size() != 1) {
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        }
        String rootAlias = currentRoot.get(0).getAlias();
        X509Certificate rootCert = (X509Certificate) keyStore.getCertificate(rootAlias);
        String rootKeyId = AuthorityCrlUtility.getSubjectKeyIdHex(rootCert);

        CrlStore latest = dbHelper.getLatestCrl(rootKeyId);
        LocalDateTime latestRevocation = dbHelper.getLatestRevocationTime(rootKeyId);
        boolean reusable = latest != null
                && timestamp.isBefore(latest.getNextUpdate().minusHours(iacaCrlRefreshBeforeHours))
                && (latestRevocation == null || !latestRevocation.isAfter(latest.getThisUpdate()));
        IACACrlResponseDto response = new IACACrlResponseDto();
        if (reusable) {
            response.setCrl(latest.getCrlData());
            response.setThisUpdate(latest.getThisUpdate());
            response.setNextUpdate(latest.getNextUpdate());
            response.setCrlNumber(latest.getCrlNumber());
            return response;
        }

        List<AuthorityCrlUtility.RevokedEntry> entries = new ArrayList<>();
        for (KeyRevocation revoked : dbHelper.getRevokedKeys(rootKeyId)) {
            entries.add(new AuthorityCrlUtility.RevokedEntry(new java.math.BigInteger(revoked.getCertSerial(), 16),
                    java.util.Date.from(revoked.getRevocationTime().toInstant(java.time.ZoneOffset.UTC)),
                    revoked.getReasonCode()));
        }
        long crlNumber = latest == null ? 1L : latest.getCrlNumber() + 1;
        LocalDateTime nextUpdate = timestamp.plusDays(iacaCrlValidityDays);
        java.security.cert.X509CRL crl = AuthorityCrlUtility.generateCrl(
                keyStore.getAsymmetricKey(rootAlias).getPrivateKey(), rootCert, entries,
                java.util.Date.from(timestamp.toInstant(java.time.ZoneOffset.UTC)),
                java.util.Date.from(nextUpdate.toInstant(java.time.ZoneOffset.UTC)), crlNumber,
                keyStore.getKeystoreProviderName());
        String crlData;
        try {
            crlData = CryptoUtil.encodeToURLSafeBase64(crl.getEncoded());
        } catch (java.security.cert.CRLException e) {
            throw new KeystoreProcessingException(KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorCode(),
                    KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
        }
        dbHelper.storeCrl(rootAlias, rootKeyId, crlNumber, timestamp, nextUpdate, crlData);
        response.setCrl(crlData);
        response.setThisUpdate(timestamp);
        response.setNextUpdate(nextUpdate);
        response.setCrlNumber(crlNumber);
        return response;
    }

    private KeyPairGenerateResponseDto generateAuthorityAndBuildResponse(String responseObjectType, String appId,
            String refId, LocalDateTime timestamp, Map<String, List<KeyAlias>> keyAliasMap,
            KeyPairGenerateRequestDto request) {
        if (Boolean.TRUE.equals(request == null ? null : request.getForce())
                && !IACAKeyConstants.isIACARoot(appId, refId)) {
            // force replaces the current Document Signer key, an indirect revocation recorded for the CRL.
            keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS).forEach(current -> recordRevocation(current,
                    getAuthorityCertificate(current.getAlias()), RevocationReason.SUPERSEDED, timestamp));
        }
        String alias = UUID.randomUUID().toString();
        ImmutablePair<String, X509Certificate> generated = createAuthorityKey(alias, appId, refId, timestamp,
                keyAliasMap.get(KeymanagerConstant.KEYALIAS), request);
        X509Certificate cert = generated.getRight();
        return buildResponseObject(responseObjectType, appId, refId, timestamp, alias,
                DateUtils2.parseDateToLocalDateTime(cert.getNotBefore()),
                DateUtils2.parseDateToLocalDateTime(cert.getNotAfter()), request, cert);
    }

    /**
     * Shared generation logic for the IACA root and the Document Signer keys
     * (ISO/IEC 18013-5). The certificate is built and stored in a single keystore call.
     *
     * @param request may be null when invoked from the key rotation paths; the previous
     *                certificate's subject is reused in that case.
     * @return pair of (unique identifier, generated certificate)
     */
    private ImmutablePair<String, X509Certificate> createAuthorityKey(String alias, String appId, String refId,
            LocalDateTime timestamp, List<KeyAlias> keyAliases, KeyPairGenerateRequestDto request) {
        Object[] details = createAuthorityKeyDetails(alias, appId, refId, timestamp, keyAliases, request);
        return ImmutablePair.of((String) details[2], (X509Certificate) details[1]);
    }

    /** Ed25519 DS keys are kept wrapped in the DB key store when the HSM has no Ed25519 support. */
    private boolean isAuthorityKeyInDBStore(String refId) {
        return KeyReferenceIdConsts.ED25519_SIGN.name().equals(refId) && !ed25519SupportFlag;
    }

    /**
     * @return {private key (only for DB stored keys, else null), certificate, unique identifier}
     */
    private Object[] createAuthorityKeyDetails(String alias, String appId, String refId,
            LocalDateTime timestamp, List<KeyAlias> keyAliases, KeyPairGenerateRequestDto request) {
        String ref = refId == null ? KeymanagerConstant.EMPTY : refId;
        boolean root = IACAKeyConstants.isIACARoot(appId, ref);
        boolean dbStored = isAuthorityKeyInDBStore(ref);

        if ((iacaIssuerAltNameEmail == null || iacaIssuerAltNameEmail.trim().isEmpty())
                && (iacaIssuerAltNameUri == null || iacaIssuerAltNameUri.trim().isEmpty())) {
            throw invalidIacaConfig("mosip.kernel.keymanager.iaca.issuer-alt-name.email or .uri must be configured.");
        }
        if (iacaCrlDistributionUrl == null || iacaCrlDistributionUrl.trim().isEmpty()) {
            throw invalidIacaConfig("mosip.kernel.keymanager.iaca.crl-distribution-url must be configured.");
        }

        String keyType = dbStored ? null : getAuthorityKeyType(ref);

        // Resolve the issuer: none for the self-signed root, the current IACA root for a DS.
        String signKeyAlias = null;
        X509Certificate issuerCert = null;
        LocalDateTime issuerExpiry = null;
        if (!root) {
            String[] issuerAlias = new String[1];
            issuerExpiry = resolveIacaIssuer(timestamp, issuerAlias);
            signKeyAlias = issuerAlias[0];
            issuerCert = (X509Certificate) keyStore.getCertificate(signKeyAlias);
        }

        LocalDateTime expiry = dbHelper.getExpiryPolicy(appId, timestamp, keyAliases);
        if (root) {
            LocalDateTime cap = timestamp.plusYears(IACAKeyConstants.MAX_ROOT_VALIDITY_YEARS);
            expiry = expiry.isAfter(cap) ? cap : expiry;
        } else {
            LocalDateTime cap = timestamp.plusDays(IACAKeyConstants.MAX_DS_VALIDITY_DAYS);
            expiry = expiry.isAfter(cap) ? cap : expiry;
            expiry = expiry.isAfter(issuerExpiry) ? issuerExpiry : expiry;
        }

        AuthorityCertificateParameters params = buildAuthorityParameters(appId, ref, root, timestamp, expiry,
                keyAliases, request);

        PrivateKey wrappedPrivateKey = null;
        X509Certificate cert;
        if (dbStored) {
            // Ed25519 DS key generated outside the HSM, wrapped with the application's master key, kept in DB.
            KeyPair keyPair = keyGenerator.getEd25519KeyPair();
            wrappedPrivateKey = keyPair.getPrivate();
            CertificateInfo<X509Certificate> master = getCertificateFromHSM(appId, timestamp, KeymanagerConstant.EMPTY);
            String encryptedPrivateKey;
            try {
                encryptedPrivateKey = CryptoUtil.encodeToURLSafeBase64(
                        keymanagerUtil.encryptKey(wrappedPrivateKey, master.getCertificate().getPublicKey()));
            } catch (InvalidDataException | InvalidKeyException | NullDataException | NullKeyException
                    | NullMethodException e) {
                throw new CryptoException(KeymanagerErrorConstant.CRYPTO_EXCEPTION.getErrorCode(),
                        KeymanagerErrorConstant.CRYPTO_EXCEPTION.getErrorMessage() + e.getErrorText());
            }
            PrivateKey signPrivateKey = keyStore.getAsymmetricKey(signKeyAlias).getPrivateKey();
            cert = AuthorityCertificateUtility.generateAuthorityX509Certificate(signPrivateKey, issuerCert,
                    keyPair.getPublic(), params, keyStore.getKeystoreProviderName());
            AuthorityCertificateUtility.validateAuthorityCertificate(cert, issuerCert);
            dbHelper.storeKeyInDBStore(alias, master.getAlias(), keymanagerUtil.getPEMFormatedData(cert),
                    encryptedPrivateKey);
        } else {
            if (!(keyStore instanceof AuthorityKeyStore)) {
                throw new KeystoreProcessingException(KeymanagerErrorCode.ALGORITHM_NOT_SUPPORTED.getErrorCode(),
                        KeymanagerErrorCode.ALGORITHM_NOT_SUPPORTED.getErrorMessage()
                                + " Configured keystore does not support authority (IACA/DS) key generation.");
            }
            ((AuthorityKeyStore) keyStore).generateAndStoreAuthorityAsymmetricKey(alias, signKeyAlias, params, keyType);
            cert = (X509Certificate) keyStore.getCertificate(alias);
            try {
                AuthorityCertificateUtility.validateAuthorityCertificate(cert, issuerCert);
            } catch (RuntimeException e) {
                keyStore.deleteKey(alias);
                throw e;
            }
        }

        String certThumbprint = cryptomanagerUtil.getCertificateThumbprintInHex(cert);
        String uniqueValue = appId + KeymanagerConstant.UNDER_SCORE + ref + KeymanagerConstant.UNDER_SCORE
                + timestamp.format(KeymanagerConstant.DATE_FORMATTER);
        String uniqueIdentifier = keymanagerUtil.getUniqueIdentifier(uniqueValue);
        dbHelper.storeKeyInAlias(appId, timestamp, ref, alias, expiry, certThumbprint, uniqueIdentifier);
        return new Object[] { wrappedPrivateKey, cert, uniqueIdentifier };
    }

    private KeymanagerServiceException invalidIacaConfig(String detail) {
        LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY, detail);
        return new KeymanagerServiceException(KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode(),
                KeymanagerErrorConstant.INVALID_REQUEST.getErrorMessage() + " " + detail);
    }

    private String getAuthorityKeyType(String ref) {
        if (KeyReferenceIdConsts.RSA_2048_SIGN.name().equals(ref)) {
            return KeymanagerConstant.RSA;
        }
        if (!ref.isEmpty()) {
            return ecRefIdsAlgoNamesMap.get(ref).toLowerCase();
        }
        String curve = eccCurve == null ? KeymanagerConstant.EMPTY : eccCurve.trim();
        if (curve.isEmpty() || curve.equalsIgnoreCase(ECCurves.ED25519.name())
                || java.util.stream.Stream.of(ECCurves.values()).noneMatch(c -> c.name().equalsIgnoreCase(curve))) {
            throw invalidIacaConfig("mosip.kernel.keygenerator.ecc-curve-name must be an NIST/SECG EC curve "
                    + "(SECP256R1 or SECP256K1) for IACA keys.");
        }
        return curve;
    }

    /**
     * Finds the current IACA root key; an expired root is regenerated first (same as the ROOT key behaviour).
     *
     * @param issuerAlias out parameter, alias of the IACA root key
     * @return expiry of the IACA root key
     */
    private LocalDateTime resolveIacaIssuer(LocalDateTime timestamp, String[] issuerAlias) {
        Map<String, List<KeyAlias>> rootMap = dbHelper.getKeyAliases(IACAKeyConstants.IACA_ROOT_APP_ID,
                KeymanagerConstant.EMPTY, timestamp);
        List<KeyAlias> all = rootMap.get(KeymanagerConstant.KEYALIAS);
        List<KeyAlias> current = rootMap.get(KeymanagerConstant.CURRENTKEYALIAS);
        if (all.isEmpty()) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.KEYALIAS, IACAKeyConstants.IACA_ROOT_APP_ID,
                    "IACA root key is not generated yet.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorCode(),
                    KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorMessage());
        }
        if (current.size() > 1) {
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        }
        if (current.size() == 1) {
            issuerAlias[0] = current.get(0).getAlias();
            return current.get(0).getKeyExpiryTime();
        }
        // IACA root expired: regenerate it first, then sign the DS with the new root.
        String rootAlias = UUID.randomUUID().toString();
        ImmutablePair<String, X509Certificate> root = createAuthorityKey(rootAlias, IACAKeyConstants.IACA_ROOT_APP_ID,
                KeymanagerConstant.EMPTY, timestamp, all, null);
        issuerAlias[0] = rootAlias;
        return DateUtils2.parseDateToLocalDateTime(root.getRight().getNotAfter());
    }

    private AuthorityCertificateParameters buildAuthorityParameters(String appId, String ref, boolean root,
            LocalDateTime notBefore, LocalDateTime notAfter, List<KeyAlias> keyAliases,
            KeyPairGenerateRequestDto request) {
        AuthorityCertificateParameters params = new AuthorityCertificateParameters();
        params.setRole(root ? AuthorityCertificateParameters.Role.IACA_ROOT
                : AuthorityCertificateParameters.Role.DOCUMENT_SIGNER);
        params.setNotBefore(notBefore);
        params.setNotAfter(notAfter);
        params.setIssuerAltNameEmail(iacaIssuerAltNameEmail);
        params.setIssuerAltNameUri(iacaIssuerAltNameUri);
        params.setCrlDistributionUrl(iacaCrlDistributionUrl);

        if (request != null) {
            CertificateParameters defaults = keymanagerUtil.getCertificateParameters(request, notBefore, notAfter, appId);
            // Request value wins, then the configured IACA/DS name; the app id suffix is never added.
            String configuredCn = root ? iacaRootCommonName : iacaDsCommonName;
            String cn = firstText(request.getCommonName(), configuredCn);
            if (cn == null) {
                throw invalidIacaConfig("commonName is required in the request or configure "
                        + (root ? "mosip.kernel.keymanager.iaca.root.common-name"
                                : "mosip.kernel.keymanager.iaca.ds.common-name") + ".");
            }
            params.setCommonName(cn);
            params.setOrganization(defaults.getOrganization());
            params.setLocation(defaults.getLocation());
            if (root) {
                params.setCountry(firstText(request.getCountry(), iacaRootCountry, defaults.getCountry()));
                params.setState(firstText(request.getState(), iacaRootState, null));
            }
        } else if (keyAliases != null && !keyAliases.isEmpty()) {
            // Rotation: keep the previous subject so the issuer name chain stays stable.
            X500Principal previous = ((X509Certificate) keyStore.getCertificate(keyAliases.get(0).getAlias()))
                    .getSubjectX500Principal();
            params.setCommonName(subjectAttribute(previous, BCStyle.CN));
            params.setOrganization(subjectAttribute(previous, BCStyle.O));
            params.setLocation(subjectAttribute(previous, BCStyle.L));
            if (root) {
                params.setCountry(subjectAttribute(previous, BCStyle.C));
                params.setState(subjectAttribute(previous, BCStyle.ST));
            }
        } else {
            throw invalidIacaConfig("No previous certificate available to regenerate the key.");
        }
        return params;
    }

    private static String firstText(String... values) {
        for (String v : values) {
            if (v != null && !v.trim().isEmpty()) {
                return v.trim();
            }
        }
        return null;
    }

    private static String subjectAttribute(X500Principal principal, ASN1ObjectIdentifier oid) {
        RDN[] rdns = X500Name.getInstance(principal.getEncoded()).getRDNs(oid);
        return rdns.length == 0 ? null : IETFUtils.valueToString(rdns[0].getFirst().getValue());
    }

    private String getRootKeyAlias(String appId, LocalDateTime timestamp) {
        Map<String, List<KeyAlias>> rootKeyAliasMap = dbHelper.getKeyAliases(rootKeyApplicationId, KeymanagerConstant.EMPTY, timestamp);
        List<KeyAlias> rootCurrentKeyAlias = rootKeyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);
        String rootKeyAlias = null;
        if (rootCurrentKeyAlias.size() > 1) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(rootCurrentKeyAlias.size()), "CurrentKeyAlias size more than one for ROOT Key");
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        } else if (rootCurrentKeyAlias.size() == 1) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(rootCurrentKeyAlias.size()),
                    "CurrentKeyAlias size is one. Use the current root key alias as key to sign the key.");
            rootKeyAlias = rootCurrentKeyAlias.get(0).getAlias();
        }
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.ROOT_KEY, "Found Root Key.",
                "Root Key for signing the new generated key: " + rootKeyAlias);
        if (Objects.isNull(rootKeyAlias) && !appId.equals(rootKeyApplicationId)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.ROOT_KEY,
                    "Root Key Error", "ROOT Key not available to sign the new generated key.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.ROOT_KEY_NOT_FOUND.getErrorCode(),
                    KeymanagerErrorConstant.ROOT_KEY_NOT_FOUND.getErrorMessage());
        }
        return rootKeyAlias;
    }

    private CertificateInfo<X509Certificate> generateAndStoreAsymmetricKey(String alias, String rootKeyAlias, CertificateParameters certParams, KeyPairGenerateRequestDto request,
                                                                           LocalDateTime generationDateTime, LocalDateTime expiryDateTime, Map<String, List<KeyAlias>> keyAliasMap) {

        X509Certificate x509Cert = null;
        String applicationId = request.getApplicationId();
        String refId = request.getReferenceId();
        String genAlias = alias;
        if (keymanagerUtil.isValidReferenceId(refId) &&
                (Arrays.stream(KeyReferenceIdConsts.values()).anyMatch((rId) -> rId.name().equals(refId)))) {
            if (refId.equals(KeyReferenceIdConsts.EC_SECP256K1_SIGN.name()) ||
                    refId.equals(KeyReferenceIdConsts.EC_SECP256R1_SIGN.name()) ||
                    (refId.equals(KeyReferenceIdConsts.ED25519_SIGN.name()) && ed25519SupportFlag)) {
                keyStore.generateAndStoreAsymmetricKey(alias, rootKeyAlias, certParams,
                        ecRefIdsAlgoNamesMap.get(refId).toLowerCase());
                x509Cert = (X509Certificate) keyStore.getCertificate(alias);
                storeAsymmetricKey(alias, applicationId, refId, keyAliasMap, x509Cert, generationDateTime, expiryDateTime);
            } else if (refId.equals(KeyReferenceIdConsts.ED25519_SIGN.name())) {
                // ed25519SupportFlag enabled, this code will not get executed.
                // Generate KeyPair outside HSM and wrap the private key using component master key.
                // store the encrypted private key & certificate in DB (KeyStore)
                LocalDateTime localDateTimeStamp = DateUtils2.getUTCCurrentDateTime();
                CertificateInfo<X509Certificate> certificateInfo = getCertificateFromDBStore(request.getApplicationId(),
                        localDateTimeStamp, request.getReferenceId(), true);
                x509Cert = certificateInfo.getCertificate();
                genAlias = certificateInfo.getAlias();
            } else if (refId.equals(KeyReferenceIdConsts.RSA_2048_SIGN.name())) {
                keyStore.generateAndStoreAsymmetricKey(alias, rootKeyAlias, certParams);
                x509Cert = (X509Certificate) keyStore.getCertificate(alias);
                storeAsymmetricKey(alias, applicationId, refId, keyAliasMap, x509Cert, generationDateTime, expiryDateTime);
            }
            return new CertificateInfo<>(genAlias, x509Cert);
        }

		if (!masterKeyAlgorithm.trim().equals(KeymanagerConstant.RSA)) {
			keyStore.generateAndStoreAsymmetricKey(alias, rootKeyAlias, certParams,
					refId.equals(KeymanagerConstant.X25519_ENC_KEY_REF_ID)
							? KeymanagerConstant.X25519_KEY_TYPE : eccCurve);
        } else {
            keyStore.generateAndStoreAsymmetricKey(alias, rootKeyAlias, certParams);
        }
        x509Cert = (X509Certificate) keyStore.getCertificate(alias);
        storeAsymmetricKey(alias, applicationId, refId, keyAliasMap, x509Cert, generationDateTime, expiryDateTime);
        return new CertificateInfo<>(genAlias, x509Cert);
    }

    private void storeAsymmetricKey(String alias, String appId, String refId, Map<String, List<KeyAlias>> keyAliasMap,
                                    X509Certificate x509Cert, LocalDateTime generationDateTime, LocalDateTime expiryDateTime) {

        String certThumbprint = cryptomanagerUtil.getCertificateThumbprintInHex(x509Cert);
        String uniqueValue = appId + KeymanagerConstant.UNDER_SCORE + refId + KeymanagerConstant.UNDER_SCORE +
                generationDateTime.format(KeymanagerConstant.DATE_FORMATTER);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                "Unique Value formatter: " + uniqueValue);
        String uniqueIdentifier = keymanagerUtil.getUniqueIdentifier(uniqueValue);
        dbHelper.storeKeyInAlias(appId, generationDateTime, refId, alias, expiryDateTime, certThumbprint, uniqueIdentifier);
    }

    private KeyPairGenerateResponseDto buildResponseObject(String responseObjectType, String appId, String refId,
                                                           LocalDateTime timestamp, String keyAlias, LocalDateTime generationDateTime, LocalDateTime expiryDateTime,
                                                           KeyPairGenerateRequestDto request, X509Certificate x509Cert) {

        if (responseObjectType.toUpperCase().equals(KeymanagerConstant.REQUEST_TYPE_CERTIFICATE)) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                    "Getting Key Certificate for application ID: " + appId + ", RefId: " + refId);
            // for already generated key, fetching certificate.
            if (Objects.isNull(x509Cert)) {
                Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper.getKeyStoreFromDB(keyAlias);
                Object[] keyDetailsArr = getKeyDetails(keyFromDBStore, keyAlias);
                x509Cert = (X509Certificate) keyDetailsArr[1];
            }

            KeyPairGenerateResponseDto responseDto = new KeyPairGenerateResponseDto();
            responseDto.setCertificate(keymanagerUtil.getPEMFormatedData(x509Cert));
            responseDto.setExpiryAt(DateUtils2.parseDateToLocalDateTime(x509Cert.getNotAfter()));
            responseDto.setIssuedAt(DateUtils2.parseDateToLocalDateTime(x509Cert.getNotBefore()));
            responseDto.setTimestamp(timestamp);
            return responseDto;
        }

        if (responseObjectType.toUpperCase().equals(KeymanagerConstant.REQUEST_TYPE_CSR)) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                    "Getting Key CSR for application ID: " + appId + ", RefId: " + refId);

            //PublicKey publicKey = ((X509Certificate) keyStore.getCertificate(keyAlias)).getPublicKey();
            Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper.getKeyStoreFromDB(keyAlias);
            Object[] keyDetailsArr = getKeyDetails(keyFromDBStore, keyAlias);
            if (Objects.isNull(x509Cert)) {
                x509Cert = (X509Certificate) keyDetailsArr[1];
            }
            PublicKey publicKey = x509Cert.getPublicKey();
            //PrivateKey privateKey = keyStore.getPrivateKey(keyAlias);
            PrivateKey privateKey = (PrivateKey) keyDetailsArr[0];
            KeyPairGenerateResponseDto responseDto = new KeyPairGenerateResponseDto();
            CertificateParameters certParams;
            if (sanHelper.hasSANappIdAndRefId(appId, refId)) {
                Map<String, String> altNamesMap = keymanagerUtil.getSanValues(appId, refId);
                certParams = keymanagerUtil.getCertificateParametersIncludeSAN(request, generationDateTime, expiryDateTime, appId, altNamesMap);
            } else {
                certParams = keymanagerUtil.getCertificateParameters(request, generationDateTime, expiryDateTime, appId);
            }
            responseDto.setCertSignRequest(keymanagerUtil.getCSR(privateKey, publicKey, certParams, publicKey.getAlgorithm()));
            responseDto.setExpiryAt(expiryDateTime);
            responseDto.setIssuedAt(generationDateTime);
            responseDto.setTimestamp(timestamp);
            return responseDto;
        }
        LOGGER.error(KeymanagerConstant.SESSIONID, "Response Object Type", null,
                "Invalid Response Object type provided for the key pair");
        throw new InvalidResponseObjectTypeException(KeymanagerErrorConstant.INVALID_RESPONSE_TYPE.getErrorCode(),
                KeymanagerErrorConstant.INVALID_RESPONSE_TYPE.getErrorMessage());
    }


    @Override
    public KeyPairGenerateResponseDto getCertificate(String appId, Optional<String> refId) {
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                KeymanagerConstant.GET_CERTIFICATE);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.REFERENCEID, refId.toString(),
                KeymanagerConstant.GET_CERTIFICATE);

        LocalDateTime localDateTimeStamp = DateUtils2.getUTCCurrentDateTime();
        CertificateInfo<X509Certificate> certificateData = null;
        if (!refId.isPresent() || refId.get().trim().isEmpty()) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Reference Id is not present. Will get Certificate from HSM");
            certificateData = getCertificateFromHSM(appId, localDateTimeStamp, KeymanagerConstant.EMPTY);
        } else if ((appId.equalsIgnoreCase(signApplicationid) && refId.isPresent()
                && refId.get().equals(certificateSignRefID)) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.EC_SECP256K1_SIGN.name())) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.EC_SECP256R1_SIGN.name())) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.ED25519_SIGN.name())
                        && ed25519SupportFlag) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.RSA_2048_SIGN.name()))) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Reference Id is present and it is " + refId.get() + " reference. Will get Certificate from HSM");
            certificateData = getCertificateFromHSM(appId, localDateTimeStamp, refId.get());
        } else {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Reference Id is present. Will get Certificate from DB store");
            certificateData = getCertificateFromDBStore(appId, localDateTimeStamp, refId.get(), false);
        }

        X509Certificate x509Cert = certificateData.getCertificate();
        KeyPairGenerateResponseDto responseDto = new KeyPairGenerateResponseDto();
        responseDto.setCertificate(keymanagerUtil.getPEMFormatedData(x509Cert));
        responseDto.setExpiryAt(DateUtils2.parseDateToLocalDateTime(x509Cert.getNotAfter()));
        responseDto.setIssuedAt(DateUtils2.parseDateToLocalDateTime(x509Cert.getNotBefore()));
        responseDto.setTimestamp(localDateTimeStamp);
        return responseDto;
    }

    @SuppressWarnings("java:S3655")
    // added suppress for sonarcloud, because handling the optional object properly in other if conditions.
    @Override
    public KeyPairGenerateResponseDto generateCSR(CSRGenerateRequestDto csrGenRequestDto) {

        String appId = csrGenRequestDto.getApplicationId();
        Optional<String> refId = Optional.ofNullable(csrGenRequestDto.getReferenceId());
        LocalDateTime localDateTimeStamp = DateUtils2.getUTCCurrentDateTime();

        dbHelper.getKeyPolicy(appId);
        CertificateInfo<X509Certificate> certificateData = null;
        if (!refId.isPresent() || refId.get().trim().isEmpty()) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Reference Id is not present. Will get Certificate from HSM");
            certificateData = getCertificateFromHSM(appId, localDateTimeStamp, KeymanagerConstant.EMPTY);
        } else if (appId.equalsIgnoreCase(KeymanagerConstant.KERNEL_APP_ID) && refId.isPresent()
                && refId.get().equalsIgnoreCase(KeymanagerConstant.KERNEL_IDENTIFY_CACHE)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.KERNEL_APP_ID, KeymanagerConstant.EMPTY,
                    "Reference Id is present and it is IDENTITY_CACHE reference id. CSR generation not possible.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.GENERATION_CSR_ALLOWED.getErrorCode(),
                    KeymanagerErrorConstant.GENERATION_CSR_ALLOWED.getErrorMessage());
        } else if ((appId.equalsIgnoreCase(signApplicationid) && refId.isPresent()
                && refId.get().equals(certificateSignRefID)) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.EC_SECP256K1_SIGN.name())) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.EC_SECP256R1_SIGN.name())) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.ED25519_SIGN.name())
                        && ed25519SupportFlag)) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Reference Id is present and it is " + refId.get() + " reference. Will get Certificate from HSM");
            certificateData = getCertificateFromHSM(appId, localDateTimeStamp, refId.get());
        } else {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Reference Id is present. Will get Certificate from DB store");
            certificateData = getCertificateFromDBStore(appId, localDateTimeStamp, refId.get(), false);
        }

        String keyAlias = certificateData.getAlias();
        Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper.getKeyStoreFromDB(keyAlias);

        Object[] keyDetailsArr = getKeyDetails(keyFromDBStore, keyAlias);
        PrivateKey signPrivateKey = (PrivateKey) keyDetailsArr[0];
        X509Certificate x509Cert = (X509Certificate) keyDetailsArr[1];

        LocalDateTime generationDateTime = DateUtils2.parseDateToLocalDateTime(x509Cert.getNotBefore());
        LocalDateTime expiryDateTime = DateUtils2.parseDateToLocalDateTime(x509Cert.getNotAfter());
        CertificateParameters certParams = keymanagerUtil.getCertificateParameters(csrGenRequestDto, generationDateTime, expiryDateTime);
        KeyPairGenerateResponseDto responseDto = new KeyPairGenerateResponseDto();
        responseDto.setCertSignRequest(keymanagerUtil.getCSR(signPrivateKey, x509Cert.getPublicKey(), certParams, signPrivateKey.getAlgorithm()));
        responseDto.setExpiryAt(expiryDateTime);
        responseDto.setIssuedAt(generationDateTime);
        responseDto.setTimestamp(localDateTimeStamp);
        if ((refId.isPresent() || !refId.get().trim().isEmpty()) && (!appId.equalsIgnoreCase(signApplicationid) &&
                !refId.get().equals(certificateSignRefID))) {
            keymanagerUtil.destoryKey(signPrivateKey);
        }
        return responseDto;
    }

    @SuppressWarnings("unused")
    private KeyAlias getKeyAlias(String appId, String refId) {

        if (!keymanagerUtil.isValidApplicationId(appId)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, null,
                    "Invalid application ID provided to get Object details.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode(),
                    KeymanagerErrorConstant.INVALID_REQUEST.getErrorMessage());
        }

        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                "to get KeyInfo for application ID: " + appId + ", RefId: " + refId);
        Optional<KeyPolicy> keyPolicy = dbHelper.getKeyPolicy(appId);
        LocalDateTime timestamp = DateUtils2.getUTCCurrentDateTime();
        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(appId, refId, timestamp);
        List<KeyAlias> currentKeyAlias = keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);

        if (currentKeyAlias.size() > 1) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()), "CurrentKeyAlias size more than one");
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        } else if (currentKeyAlias.isEmpty()) {
            // checking empty because after certificate expiry new CSR request should be called to generate new key pair.
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()),
                    "CurrentKeyAlias size is zero for this applicationId and timestamp");
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        }
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                String.valueOf(currentKeyAlias.size()),
                "key details present in DB: " + currentKeyAlias.get(0));
        KeyAlias fetchedKeyAlias = currentKeyAlias.get(0);
        return fetchedKeyAlias;
    }

    private Object[] getKeyDetails(Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore, String keyAlias) {

        if (!keyFromDBStore.isPresent()) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.KEYFROMDB, KeymanagerConstant.KEYALIAS,
                    "Key in DBStore does not exist for this alias. So fetching the certificate from HSM.");
            PrivateKeyEntry signKeyEntry = keyStore.getAsymmetricKey(keyAlias);
            PrivateKey signPrivateKey = signKeyEntry.getPrivateKey();
            X509Certificate x509Cert = (X509Certificate) signKeyEntry.getCertificate();
            return new Object[]{signPrivateKey, x509Cert};
        }
        try {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Getting Master Key entry from keystore. for master key alias: " + keyFromDBStore.get().getMasterAlias());
            PrivateKeyEntry masterKeyEntry = keyStore.getAsymmetricKey(keyFromDBStore.get().getMasterAlias());
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.KEYFROMDB, KeymanagerConstant.EMPTY,
                    "master key entry found.");
            PrivateKey masterPrivateKey = masterKeyEntry.getPrivateKey();
            PublicKey masterPublicKey = masterKeyEntry.getCertificate().getPublicKey();
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Decrypt the encrypted private key using HSM master key");
            byte[] decryptedPrivateKey = keymanagerUtil.decryptKey(CryptoUtil.decodeURLSafeBase64(keyFromDBStore.get().getPrivateKey()),
                    masterPrivateKey, masterPublicKey, keyStore.getKeystoreProviderName());
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.KEYFROMDB, KeymanagerConstant.EMPTY,
                    "Private key decrypted from HSM master key.");
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "constructing the certificate from db certificate data.");
            X509Certificate x509Cert = (X509Certificate) keymanagerUtil.convertToCertificate(keyFromDBStore.get().getCertificateData());
            String keyAlgorithm = x509Cert.getPublicKey().getAlgorithm();
            PrivateKey signPrivateKey = null;
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Building Private Key Using PKCS8EncodedKeySpec");
            if (keyAlgorithm.equals(KeymanagerConstant.ED25519_KEY_TYPE) ||
                    keyAlgorithm.equals(KeymanagerConstant.ED25519_ALG_OID) ||
                    keyAlgorithm.equals(KeymanagerConstant.EDDSA_KEY_TYPE)) {
                signPrivateKey = keyGenerator.buildPrivateKey(decryptedPrivateKey);
            } else {
                signPrivateKey = KeyFactory.getInstance(keyAlgorithm).generatePrivate(new PKCS8EncodedKeySpec(decryptedPrivateKey));
            }

            return new Object[]{signPrivateKey, x509Cert};
        } catch (InvalidDataException | InvalidKeyException | NullDataException | NullKeyException
                 | NullMethodException | InvalidKeySpecException | NoSuchAlgorithmException e) {
            throw new CryptoException(KeymanagerErrorConstant.CRYPTO_EXCEPTION.getErrorCode(),
                    KeymanagerErrorConstant.CRYPTO_EXCEPTION.getErrorMessage() + e.getMessage(), e);
        } catch (Throwable e) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, null,
                    "Invalid Certificate Data provided to upload the certificate.", e);
            throw new CryptoException(KeymanagerErrorConstant.CRYPTO_EXCEPTION.getErrorCode(),
                    KeymanagerErrorConstant.CRYPTO_EXCEPTION.getErrorMessage() + e.getMessage(), e);
        }
    }

    @Override
    public UploadCertificateResponseDto uploadCertificate(UploadCertificateRequestDto uploadCertRequestDto) {
        String appId = uploadCertRequestDto.getApplicationId();
        String refId = uploadCertRequestDto.getReferenceId();
        String certificateData = uploadCertRequestDto.getCertificateData();

        if (!keymanagerUtil.isValidCertificateData(certificateData)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, null,
                    "Invalid Certificate Data provided to upload the certificate.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode(),
                    KeymanagerErrorConstant.INVALID_REQUEST.getErrorMessage());
        }

        LocalDateTime timestamp = DateUtils2.getUTCCurrentDateTime();
        KeyAlias currentKeyAlias = getKeyAlias(appId, refId);
        String keyAlias = currentKeyAlias.getAlias();
        Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper.getKeyStoreFromDB(keyAlias);

        Object[] keyDetailsArr = getKeyDetails(keyFromDBStore, keyAlias);
        PrivateKey privateKey = (PrivateKey) keyDetailsArr[0];
        X509Certificate x509Cert = (X509Certificate) keyDetailsArr[1];

        X509Certificate reqX509Cert = (X509Certificate) keymanagerUtil.convertToCertificate(certificateData);
        if (!Arrays.equals(x509Cert.getPublicKey().getEncoded(), reqX509Cert.getPublicKey().getEncoded())) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, null,
                    "Certificate Key is not matching with the available key.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.KEY_NOT_MATCHING.getErrorCode(),
                    KeymanagerErrorConstant.KEY_NOT_MATCHING.getErrorMessage());
        }
        LocalDateTime notBeforeDate = keymanagerUtil.convertToUTC(reqX509Cert.getNotBefore());
        LocalDateTime notAfterDate = keymanagerUtil.convertToUTC(reqX509Cert.getNotAfter());
        if (!keyFromDBStore.isPresent()) {
            keyStore.storeCertificate(keyAlias, privateKey, reqX509Cert);
        } else {
            dbHelper.storeKeyInDBStore(keyAlias, keyFromDBStore.get().getMasterAlias(), keymanagerUtil.getPEMFormatedData(reqX509Cert),
                    keyFromDBStore.get().getPrivateKey());
        }
        // Need to be check if any data got encrypted with the existing certificate and thumbprint is prepended to the encrypted data.
        // Need to add in documentation about this limitation.
        String certThumbprint = cryptomanagerUtil.getCertificateThumbprintInHex(reqX509Cert);
        String uniqueValue = appId + KeymanagerConstant.UNDER_SCORE + refId + KeymanagerConstant.UNDER_SCORE +
                timestamp.format(KeymanagerConstant.DATE_FORMATTER);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                "Unique Value formatter: " + uniqueValue);
        String uniqueIdentifier = keymanagerUtil.getUniqueIdentifier(uniqueValue);
        dbHelper.storeKeyInAlias(appId, notBeforeDate, refId, keyAlias, notAfterDate, certThumbprint, uniqueIdentifier);
        UploadCertificateResponseDto responseDto = new UploadCertificateResponseDto();
        responseDto.setStatus(KeymanagerConstant.UPLOAD_SUCCESS);
        responseDto.setTimestamp(timestamp);
        return responseDto;
    }

    @SuppressWarnings("java:S3655")
    // added suppress for sonarcloud, because handling the optional object properly in other if conditions.
    @Override
    public UploadCertificateResponseDto uploadOtherDomainCertificate(UploadCertificateRequestDto uploadCertRequestDto) {

        String appId = uploadCertRequestDto.getApplicationId();
        String refId = uploadCertRequestDto.getReferenceId();
        String certificateData = uploadCertRequestDto.getCertificateData();

        if (!keymanagerUtil.isValidCertificateData(certificateData) || !keymanagerUtil.isValidReferenceId(refId) ||
                !keymanagerUtil.isValidApplicationId(appId)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, null,
                    "Invalid Data provided to upload other domain certificate.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode(),
                    KeymanagerErrorConstant.INVALID_REQUEST.getErrorMessage());
        }

        if (appId.equalsIgnoreCase(signApplicationid) && refId.equalsIgnoreCase(certificateSignRefID)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                    "Not allowed to upload other domain certificate with AppId: " + signApplicationid + " & RefId: SIGN.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.SIGN_APP_ID_REFERENCEID_NOT_ALLOWED.getErrorCode(),
                    KeymanagerErrorConstant.SIGN_APP_ID_REFERENCEID_NOT_ALLOWED.getErrorMessage());
        }
        if (keymanagerUtil.isValidReferenceId(refId) &&
                (Arrays.stream(KeyReferenceIdConsts.values()).anyMatch((rId) -> rId.name().equals(refId)))) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                    "Not allowed to upload other domain certificate with RefId: " + refId
                            + ", This refId is reserve for ECC algorithms.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.EC_SIGN_REFERENCE_ID_NOT_SUPPORTED.getErrorCode(),
                    KeymanagerErrorConstant.EC_SIGN_REFERENCE_ID_NOT_SUPPORTED.getErrorMessage());
        }

        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                "to get KeyInfo for application ID: " + appId + ", RefId: " + refId);
        LocalDateTime timestamp = DateUtils2.getUTCCurrentDateTime();
        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(appId, refId, timestamp);
        List<KeyAlias> currentKeyAlias = keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);

        if (currentKeyAlias.size() > 1) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()), "CurrentKeyAlias size more than one");
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        }


        List<KeyAlias> keyAliasList = keyAliasMap.get(KeymanagerConstant.KEYALIAS);
        X509Certificate reqX509Cert = (X509Certificate) keymanagerUtil.convertToCertificate(certificateData);
        String certThumbprint = cryptomanagerUtil.getCertificateThumbprintInHex(reqX509Cert);
        LocalDateTime notBeforeDate = keymanagerUtil.convertToUTC(reqX509Cert.getNotBefore());
        LocalDateTime notAfterDate = keymanagerUtil.convertToUTC(reqX509Cert.getNotAfter());
        if (currentKeyAlias.isEmpty() && keyAliasList.isEmpty()) {
            return storeAndBuildResponse(appId, refId, reqX509Cert, notBeforeDate, notAfterDate, certThumbprint);
        }

        // Current valid key is not available and expired key is available in key_alias, but certificate not available in key_store
        if (currentKeyAlias.isEmpty() && keyAliasList.size() > 0) {
            String keyAlias = keyAliasList.get(0).getAlias();
            Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper.getKeyStoreFromDB(keyAlias);
            if (!keyFromDBStore.isPresent()) {
                LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                        "Other valid key is available, so not allowed to upload certificate.");
                throw new KeymanagerServiceException(KeymanagerErrorConstant.VALID_KEY_ALREADY_EXIST.getErrorCode(),
                        KeymanagerErrorConstant.VALID_KEY_ALREADY_EXIST.getErrorMessage());
            }
            return storeAndBuildResponse(appId, refId, reqX509Cert, notBeforeDate, notAfterDate, certThumbprint);
        }

        // Current valid key is available in key_alias, but not certificate available in key_store
        String keyAlias = currentKeyAlias.get(0).getAlias();
        Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper.getKeyStoreFromDB(keyAlias);
        if (!keyFromDBStore.isPresent() && currentKeyAlias.size() == 1) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Other domain valid key is not available in key store, so not allowed to upload certificate.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.OTHER_DOMAIN_VALID_KEY_NOT_EXIST.getErrorCode(),
                    KeymanagerErrorConstant.OTHER_DOMAIN_VALID_KEY_NOT_EXIST.getErrorMessage());
        }

        // master key alias & key alias should be same & private key should not available for other domain certificates.
        String masterKeyAlias = keyFromDBStore.get().getMasterAlias();
        String privateKeyObj = keyFromDBStore.get().getPrivateKey();
        if (!keyAlias.equals(masterKeyAlias) || !privateKeyObj.equals(KeymanagerConstant.KS_PK_NA)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, null,
                    "Not Allowed to update certificate for other domains if private key available.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.PRIVATE_KEY_FOUND.getErrorCode(),
                    KeymanagerErrorConstant.PRIVATE_KEY_FOUND.getErrorMessage());
        }

        //
        if (currentKeyAlias.get(0).getCertThumbprint().equals(certThumbprint)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                    "Not Allowed to upload same certificate for other domains. " +
                            "Current available certificate thumbprint matching with input certificate thumbprint.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.CERTIFICATE_ALREADY_EXIST.getErrorCode(),
                    KeymanagerErrorConstant.CERTIFICATE_ALREADY_EXIST.getErrorMessage());
        }

        LocalDateTime expireTime = timestamp.minusMinutes(1L);
        dbHelper.storeKeyInAlias(appId, currentKeyAlias.get(0).getKeyGenerationTime(), refId, keyAlias, expireTime,
                currentKeyAlias.get(0).getCertThumbprint(), currentKeyAlias.get(0).getUniqueIdentifier());
        return storeAndBuildResponse(appId, refId, reqX509Cert, notBeforeDate, notAfterDate, certThumbprint);
    }

    private UploadCertificateResponseDto storeAndBuildResponse(String appId, String refId, X509Certificate reqX509Cert,
                                                               LocalDateTime notBeforeDate, LocalDateTime notAfterDate,
                                                               String certThumbprint) {
        String alias = UUID.randomUUID().toString();
        dbHelper.storeKeyInDBStore(alias, alias, keymanagerUtil.getPEMFormatedData(reqX509Cert), KeymanagerConstant.KS_PK_NA);

        //String certThumbprint = cryptomanagerUtil.getCertificateThumbprintInHex(reqX509Cert);
        // Using certThumbprint to allow same date certificate to upload because existing has moved expired.
        String uniqueValue = appId + KeymanagerConstant.UNDER_SCORE + refId + KeymanagerConstant.UNDER_SCORE +
                certThumbprint;
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                "Unique Value formatter: " + uniqueValue);
        String uniqueIdentifier = keymanagerUtil.getUniqueIdentifier(uniqueValue);
        dbHelper.storeKeyInAlias(appId, notBeforeDate, refId, alias, notAfterDate, certThumbprint, uniqueIdentifier);
        UploadCertificateResponseDto responseDto = new UploadCertificateResponseDto();
        responseDto.setStatus(KeymanagerConstant.UPLOAD_SUCCESS);
        responseDto.setTimestamp(DateUtils2.getUTCCurrentDateTime());
        return responseDto;
    }

    @Override
    public SymmetricKeyGenerateResponseDto generateSymmetricKey(SymmetricKeyGenerateRequestDto symGenRequestDto) {

        String appId = symGenRequestDto.getApplicationId();
        String refId = symGenRequestDto.getReferenceId();
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                KeymanagerConstant.REQ_SYM_KEY_GEN);

        if (!keymanagerUtil.isValidReferenceId(refId) ||
                !keymanagerUtil.isValidApplicationId(appId)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, null,
                    "Invalid Data provided to generate symmetric key.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode(),
                    KeymanagerErrorConstant.INVALID_REQUEST.getErrorMessage());
        }

        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                "to get KeyInfo for application ID: " + appId + ", RefId: " + refId);
        LocalDateTime timestamp = DateUtils2.getUTCCurrentDateTime();
        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(appId, refId, timestamp);
        List<KeyAlias> currentKeyAlias = keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);

        if (currentKeyAlias.size() > 1) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()), "CurrentKeyAlias size more than one");
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        }

        Boolean forceFlag = symGenRequestDto.getForce();
        if (forceFlag) {
            LOGGER.debug(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                    "Force Flag is True, Invalidating the existing key and generating new key.");
            LocalDateTime expireTime = timestamp.minusMinutes(1L);
            currentKeyAlias.forEach(alias -> {
                dbHelper.storeKeyInAlias(appId, alias.getKeyGenerationTime(), refId, alias.getAlias(), expireTime, null, null);
            });
            return generateAndBuildResponse(appId, refId, timestamp);
        }

        if (currentKeyAlias.size() == 1) {
            return buildSymGenKeyRespObject(timestamp, KeymanagerConstant.SYMM_KEY_EXISTS);
        }

        return generateAndBuildResponse(appId, refId, timestamp);
    }

    private SymmetricKeyGenerateResponseDto generateAndBuildResponse(String appId, String refId, LocalDateTime timestamp) {

        String alias = UUID.randomUUID().toString();
        LocalDateTime expiryDateTime = timestamp.plusDays(KeymanagerConstant.SYMMETRIC_KEY_VALIDITY);
        keyStore.generateAndStoreSymmetricKey(alias);
        dbHelper.storeKeyInAlias(appId, timestamp, refId, alias, expiryDateTime, null, null);
        return buildSymGenKeyRespObject(timestamp, KeymanagerConstant.GENERATE_SUCCESS);
    }

    private SymmetricKeyGenerateResponseDto buildSymGenKeyRespObject(LocalDateTime timestamp, String status) {
        SymmetricKeyGenerateResponseDto responseDto = new SymmetricKeyGenerateResponseDto();
        responseDto.setStatus(status);
        responseDto.setTimestamp(timestamp);
        return responseDto;
    }

    @Override
    public RevokeKeyResponseDto revokeKey(RevokeKeyRequestDto revokeKeyRequest) {

        String appId = revokeKeyRequest.getApplicationId();
        String refId = revokeKeyRequest.getReferenceId();
        // Disable Auto Generation of functionality not implemented yet.
        Boolean disableAutoGen = revokeKeyRequest.getDisableAutoGen() == null ? Boolean.FALSE : revokeKeyRequest.getDisableAutoGen();

        LOGGER.info(KeymanagerConstant.SESSIONID, appId, refId, KeymanagerConstant.REQ_REV_KEY);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                KeymanagerConstant.REQ_REV_KEY + disableAutoGen);

        if (IACAKeyConstants.isAuthorityKey(appId, refId)) {
            // IACA root / Document Signer keys are revoked with revokeIACAKey so the CRL stays complete.
            throw new KeymanagerServiceException(KeymanagerErrorConstant.REVOKE_NOT_ALLOWED.getErrorCode(),
                    KeymanagerErrorConstant.REVOKE_NOT_ALLOWED.getErrorMessage());
        }

        if (!keymanagerUtil.isValidReferenceId(refId) ||
                !keymanagerUtil.isValidApplicationId(appId)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, null,
                    "Invalid Data provided to revoke key.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode(),
                    KeymanagerErrorConstant.INVALID_REQUEST.getErrorMessage());
        }

        if (appId.equalsIgnoreCase(signApplicationid) && refId.equalsIgnoreCase(certificateSignRefID)) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, null,
                    "Not allowed to revoke key. AppId: KERNEL & RefId: SIGN.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.REVOKE_NOT_ALLOWED.getErrorCode(),
                    KeymanagerErrorConstant.REVOKE_NOT_ALLOWED.getErrorMessage());
        }

        LocalDateTime timestamp = DateUtils2.getUTCCurrentDateTime();
        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(appId, refId, timestamp);
        List<KeyAlias> currentKeyAlias = keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);

        if (currentKeyAlias.isEmpty() || currentKeyAlias.size() > 1) {
            LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()), "CurrentKeyAlias size more than one");
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        }

        LOGGER.debug(KeymanagerConstant.SESSIONID, appId, refId, "Invalidating the current valid key.");

        LocalDateTime expireTime = timestamp.minusMinutes(1L);
        KeyAlias currentAlias = currentKeyAlias.get(0);
        dbHelper.storeKeyInAlias(appId, currentAlias.getKeyGenerationTime(), refId, currentAlias.getAlias(), expireTime,
                currentAlias.getCertThumbprint(), currentAlias.getUniqueIdentifier());
        RevokeKeyResponseDto responseDto = new RevokeKeyResponseDto();
        responseDto.setStatus(KeymanagerConstant.KEY_REVOKED);
        responseDto.setTimestamp(timestamp);
        return responseDto;
    }

    @Override
    public AllCertificatesDataResponseDto getAllCertificates(String appId, Optional<String> refId) {

        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                KeymanagerConstant.ALL_GET_CERTIFICATES);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.REFERENCEID, refId.toString(),
                KeymanagerConstant.ALL_GET_CERTIFICATES);

        LocalDateTime localDateTimeStamp = DateUtils2.getUTCCurrentDateTime();
        CertificateDataResponseDto[] certificateDataList = null;
        if (!refId.isPresent() || refId.get().trim().isEmpty()) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Reference Id is not present. Will get All Certificates from HSM");
            certificateDataList = getAllCertificatesFromHSM(appId, localDateTimeStamp, KeymanagerConstant.EMPTY);
        } else if ((appId.equalsIgnoreCase(signApplicationid) && refId.isPresent()
                && refId.get().equals(certificateSignRefID)) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.EC_SECP256K1_SIGN.name())) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.EC_SECP256R1_SIGN.name())) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.ED25519_SIGN.name())
                        && ed25519SupportFlag) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.RSA_2048_SIGN.name()))) {

            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Reference Id is present and it is " + refId.get() + " reference. Will get all certificates from HSM");
            certificateDataList = getAllCertificatesFromHSM(appId, localDateTimeStamp, refId.get());
        } else {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Reference Id is present. Will get Certificate from DB store");
            certificateDataList = getAllCertificatesFromDBStore(appId, localDateTimeStamp, refId.get());
        }
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                "Total Number of certificates found:" + certificateDataList.length);
        AllCertificatesDataResponseDto allCertificatesDataResponseDto = new AllCertificatesDataResponseDto();
        allCertificatesDataResponseDto.setAllCertificates(certificateDataList);
        return allCertificatesDataResponseDto;
    }

    private CertificateDataResponseDto[] getAllCertificatesFromHSM(String applicationId, LocalDateTime timeStamp,
                                                                   String referenceId) {
        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(applicationId, referenceId, timeStamp);
        List<KeyAlias> keyAliases = keyAliasMap.get(KeymanagerConstant.KEYALIAS);
        List<CertificateDataResponseDto> certDataRespList = new ArrayList<>();

        for (KeyAlias keyAlias : keyAliases) {
            X509Certificate x509Cert = (X509Certificate) keyStore.getCertificate(keyAlias.getAlias());
            String pemFormatCert = keymanagerUtil.getPEMFormatedData(x509Cert);
            LocalDateTime issuedAt = keyAlias.getKeyGenerationTime();
            LocalDateTime expiryAt = keyAlias.getKeyExpiryTime();
            String keyId = SignatureUtil.convertHexToBase64(keyAlias.getUniqueIdentifier());
            certDataRespList.add(new CertificateDataResponseDto(pemFormatCert, issuedAt, expiryAt, keyId));
        }
        return certDataRespList.toArray(new CertificateDataResponseDto[0]);
    }

    private CertificateDataResponseDto[] getAllCertificatesFromDBStore(String applicationId, LocalDateTime timeStamp,
                                                                       String referenceId) {
        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(applicationId, referenceId, timeStamp);
        List<KeyAlias> keyAliases = keyAliasMap.get(KeymanagerConstant.KEYALIAS);
        List<CertificateDataResponseDto> certDataRespList = new ArrayList<>();
        for (KeyAlias keyAlias : keyAliases) {
            Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper
                    .getKeyStoreFromDB(keyAlias.getAlias());
            if (keyFromDBStore.isPresent()) {
                String certificateData = keyFromDBStore.get().getCertificateData();
                X509Certificate x509Cert = (X509Certificate) keymanagerUtil.convertToCertificate(certificateData);
                String pemFormatCert = keymanagerUtil.getPEMFormatedData(x509Cert);
                LocalDateTime issuedAt = keyAlias.getKeyGenerationTime();
                LocalDateTime expiryAt = keyAlias.getKeyExpiryTime();
                String keyId = SignatureUtil.convertHexToBase64(keyAlias.getUniqueIdentifier());
                certDataRespList.add(new CertificateDataResponseDto(pemFormatCert, issuedAt, expiryAt, keyId));
            }
        }
        return certDataRespList.toArray(new CertificateDataResponseDto[0]);
    }

    @Override
    public KeyPairGenerateResponseDto generateECSignKey(String objectType, KeyPairGenerateRequestDto request) {
        LOGGER.info(KeymanagerConstant.SESSIONID, this.getClass().getSimpleName(), KeymanagerConstant.EMPTY,
                KeymanagerConstant.GENERATE_ECC_MASTER_KEY);

        String applicationId = request.getApplicationId();
        String refId = request.getReferenceId() == null ? KeymanagerConstant.EMPTY : request.getReferenceId();
        Boolean forceFlag = request.getForce() == null ? Boolean.FALSE : request.getForce();

        LOGGER.info(KeymanagerConstant.SESSIONID, this.getClass().getSimpleName(), KeymanagerConstant.EMPTY,
                KeymanagerConstant.APPLICATIONID + ": " + applicationId);
        LOGGER.info(KeymanagerConstant.SESSIONID, this.getClass().getSimpleName(), KeymanagerConstant.EMPTY,
                KeymanagerConstant.REFERENCEID + ":" + refId.toString());

        ecKeyPairGenRequestValidator.validate(objectType, request);
        return generateKey(objectType, applicationId, refId, forceFlag, request);
    }

    public Object[] generateEd25519KeyPairDetails(String appId, String refId, LocalDateTime timeStamp, List<KeyAlias> keyAlias) {
        if (IACAKeyConstants.isAuthorityKey(appId, refId)) {
            return createAuthorityKeyDetails(UUID.randomUUID().toString(), appId, refId, timeStamp, keyAlias, null);
        }
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId, KeymanagerConstant.EMPTY,
                KeymanagerConstant.REFERENCEID, refId, "Generating Ed25519 Key Pair.");
        KeyPair keyPair = keyGenerator.getEd25519KeyPair();
        PrivateKey privateKey = keyPair.getPrivate();
        String encryptedPrivateKey;

        CertificateInfo<X509Certificate> certificateInfo = getCertificateFromHSM(appId, timeStamp, KeymanagerConstant.EMPTY);
        X509Certificate hsmX509Cert = certificateInfo.getCertificate();
        PublicKey masterPublicKey = hsmX509Cert.getPublicKey();
        String masterAlias = certificateInfo.getAlias();
        /**
         * Before storing a keypair in db, will first encrypt its private key with
         * application's master public key from softhsm's/HSM's keystore
         */
        try {
            encryptedPrivateKey = CryptoUtil.encodeToURLSafeBase64(keymanagerUtil.encryptKey(privateKey, masterPublicKey));
        } catch (InvalidDataException | InvalidKeyException | NullDataException | NullKeyException
                 | NullMethodException e) {
            throw new CryptoException(KeymanagerErrorConstant.CRYPTO_EXCEPTION.getErrorCode(),
                    KeymanagerErrorConstant.CRYPTO_EXCEPTION.getErrorMessage() + e.getErrorText());
        }
        Object[] keyObjArr = generateCertificateAndStoreKeyMetadata(appId, refId, masterAlias, encryptedPrivateKey, timeStamp, keyAlias, keyPair);
        return new Object[]{privateKey, (X509Certificate) keyObjArr[0], (String) keyObjArr[1]};
    }

    public Object[] generateCertificateAndStoreKeyMetadata(String appId, String refId, String masterAlias, String encryptedPrivateKey,
                                                           LocalDateTime timeStamp, List<KeyAlias> keyAlias, KeyPair keyPair) {
        String alias = UUID.randomUUID().toString();
        LocalDateTime generationDateTime = timeStamp;
        PrivateKeyEntry signKeyEntry = keyStore.getAsymmetricKey(masterAlias);
        LocalDateTime expiryDateTime = dbHelper.getExpiryPolicy(appId, generationDateTime, keyAlias);
        PrivateKey signPrivateKey = signKeyEntry.getPrivateKey();
        X509Certificate signCert = (X509Certificate) signKeyEntry.getCertificate();
        X500Principal signerPrincipal = signCert.getSubjectX500Principal();

        CertificateParameters certParams;
        if (sanHelper.hasSANappIdAndRefId(appId, refId)) {
            Map<String, String> altValueMap = keymanagerUtil.getSanValues(appId, refId);
            certParams = keymanagerUtil.getCertificateParametersIncludeSAN(signerPrincipal, generationDateTime, expiryDateTime, altValueMap);
        } else {
            certParams = keymanagerUtil.getCertificateParameters(signerPrincipal, generationDateTime, expiryDateTime);
        }
        X509Certificate x509Cert = (X509Certificate) CertificateUtility.generateX509Certificate(signPrivateKey, keyPair.getPublic(),
                certParams, signerPrincipal, signAlgorithm, keyStore.getKeystoreProviderName(), KeymanagerConstant.ENCRYPTION_KEY);
        String certificateData = keymanagerUtil.getPEMFormatedData(x509Cert);
        dbHelper.storeKeyInDBStore(alias, masterAlias, certificateData, encryptedPrivateKey);
        String certThumbprint = cryptomanagerUtil.getCertificateThumbprintInHex(x509Cert);
        String uniqueValue = appId + KeymanagerConstant.UNDER_SCORE + refId + KeymanagerConstant.UNDER_SCORE +
                timeStamp.format(KeymanagerConstant.DATE_FORMATTER);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                "Unique Value formatter: " + uniqueValue);
        String uniqueIdentifier = keymanagerUtil.getUniqueIdentifier(uniqueValue);
        dbHelper.storeKeyInAlias(appId, generationDateTime, refId, alias, expiryDateTime, certThumbprint, uniqueIdentifier);
        return new Object[]{x509Cert, uniqueIdentifier};
    }

    @Override
    public CertificateChainResponseDto getCertificateChain(String applicationId, Optional<String> referenceId) {
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, applicationId, KeymanagerConstant.REFERENCEID,
                referenceId, KeymanagerConstant.GET_CERTIFICATE_CHAIN);

        LocalDateTime timeStamp = DateUtils2.getUTCCurrentDateTime();
        KeyPairGenerateResponseDto certData = getCertificate(applicationId, referenceId);
        X509Certificate x509Cert = (X509Certificate) keymanagerUtil.convertToCertificate(certData.getCertificate());
        List<? extends Certificate> trustPath = keymanagerUtil.getCertificateTrustPath(x509Cert);
        Certificate[] certificateChain = trustPath == null
                ? getCertificateChainFromKeyStore(applicationId, referenceId, timeStamp)
                : trustPath.toArray(new Certificate[0]);
        String buildTrustPath = PartnerCertificateManagerUtil.buildp7bFile(certificateChain);

        CertificateChainResponseDto responseDto = new CertificateChainResponseDto();
        responseDto.setCertificatesTrustPath(buildTrustPath);
        responseDto.setTimestamp(timeStamp);
        return responseDto;
    }

    private Certificate[] getCertificateChainFromKeyStore(String applicationId, Optional<String> referenceId,
                                                           LocalDateTime timestamp) {
        String refId = KeymanagerUtil.getTrimmedValue(referenceId.orElse(null));
        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(applicationId, refId, timestamp);
        List<KeyAlias> currentKeyAliases = keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);

        if (currentKeyAliases.size() != 1) {
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        }

        String alias = currentKeyAliases.get(0).getAlias();
        return keyStore.getAsymmetricKey(alias).getCertificateChain();
    }

    @Override
    public KeyPairGenerateResponseDto generateRSASignKey(String objectType, KeyPairGenerateRequestDto request) {
        LOGGER.info(KeymanagerConstant.SESSIONID, this.getClass().getSimpleName(), KeymanagerConstant.EMPTY,
                KeymanagerConstant.GENERATE_RSA_SIGN_KEY);

        String applicationId = request.getApplicationId();
        String refId = request.getReferenceId() == null ? KeymanagerConstant.EMPTY : request.getReferenceId();
        Boolean forceFlag = request.getForce() == null ? Boolean.FALSE : request.getForce();

        LOGGER.info(KeymanagerConstant.SESSIONID, this.getClass().getSimpleName(), KeymanagerConstant.EMPTY,
                KeymanagerConstant.APPLICATIONID + ": " + applicationId);
        LOGGER.info(KeymanagerConstant.SESSIONID, this.getClass().getSimpleName(), KeymanagerConstant.EMPTY,
                KeymanagerConstant.REFERENCEID + ":" + refId.toString());

        try {
            ecKeyPairGenRequestValidator.validate(objectType, request);
        } catch (KeymanagerServiceException e) {
            LOGGER.error(KeymanagerConstant.SESSIONID, this.getClass().getSimpleName(), KeymanagerConstant.VALIDATE,
                    "Reference Id not supported for the provided application Id for RSA Sign Keys.");
            throw new KeymanagerServiceException(KeymanagerErrorConstant.RSA_SIGN_REFERENCE_ID_NOT_SUPPORTED.getErrorCode(),
                    KeymanagerErrorConstant.RSA_SIGN_REFERENCE_ID_NOT_SUPPORTED.getErrorMessage());
        }
        return generateKey(objectType, applicationId, refId, forceFlag, request);
    }

    @Override
    public KeyPairGenerateResponseDto getCertificateV2(String appId, Optional<String> refId, Optional<String> version) {
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, appId,
                KeymanagerConstant.GET_CERTIFICATE);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.REFERENCEID, refId.toString(),
                KeymanagerConstant.GET_CERTIFICATE);

        LocalDateTime localDateTimeStamp = DateUtils2.getUTCCurrentDateTime();
        CertificateInfo<X509Certificate> certificateData = null;

        Map<String, String> encAlgoMap = new HashMap<>(algorithmVersionMap);
        String keymgrVersion = version.orElse(KeymanagerConstant.EMPTY);
        encAlgoMap.put(KeymanagerConstant.EMPTY, KeymanagerConstant.BOTH);
        String encAlgorithm = encAlgoMap.getOrDefault(keymgrVersion, KeymanagerConstant.BOTH);

        if (!refId.isPresent() || refId.get().trim().isEmpty()) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Reference Id is not present. Will get Certificate from HSM");
            certificateData = getCertificateFromHSM(appId, localDateTimeStamp, KeymanagerConstant.EMPTY);
        } else if ((appId.equalsIgnoreCase(signApplicationid) && refId.isPresent()
                && refId.get().equals(certificateSignRefID)) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.EC_SECP256K1_SIGN.name())) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.EC_SECP256R1_SIGN.name())) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.ED25519_SIGN.name())
                        && ed25519SupportFlag) ||
                (refId.isPresent() && refId.get().equals(KeyReferenceIdConsts.RSA_2048_SIGN.name()))) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Reference Id is present and it is " + refId.get() + " reference. Will get Certificate from HSM");
            certificateData = getCertificateFromHSM(appId, localDateTimeStamp, refId.get());
        } else if (encAlgorithm.equals(KeymanagerConstant.RSA)) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Version is only supports RSA Encryption. Will get RSA Certificate from DB store");
            certificateData = getRSACertificateFromDBStore(appId, localDateTimeStamp, refId.get());
        } else {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Reference Id is present. Will get Certificate from DB store");
            certificateData = getCertificateFromDBStore(appId, localDateTimeStamp, refId.get(), false);
        }

        X509Certificate x509Cert = certificateData.getCertificate();
        KeyPairGenerateResponseDto responseDto = new KeyPairGenerateResponseDto();
        responseDto.setCertificate(keymanagerUtil.getPEMFormatedData(x509Cert));
        responseDto.setExpiryAt(DateUtils2.parseDateToLocalDateTime(x509Cert.getNotAfter()));
        responseDto.setIssuedAt(DateUtils2.parseDateToLocalDateTime(x509Cert.getNotBefore()));
        responseDto.setTimestamp(localDateTimeStamp);
        return responseDto;
    }

    @SuppressWarnings("unused")
    private CertificateInfo<X509Certificate> getRSACertificateFromDBStore(String applicationId, LocalDateTime timeStamp,
                                                                          String referenceId) {
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, applicationId,
                KeymanagerConstant.GETPUBLICKEYDB);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.TIMESTAMP, timeStamp.toString(),
                KeymanagerConstant.GETPUBLICKEYDB);
        LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.REFERENCEID, referenceId,
                KeymanagerConstant.GETPUBLICKEYDB);

        String alias = null;
        X509Certificate x509Cert = null;

        Map<String, List<KeyAlias>> keyAliasMap = dbHelper.getKeyAliases(applicationId, referenceId, timeStamp);
        List<KeyAlias> currentKeyAlias = keyAliasMap.get(KeymanagerConstant.CURRENTKEYALIAS);

        if (currentKeyAlias.size() > 1) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()), "CurrentKeyAlias size more than one. Throwing exception");
            throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                    KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
        } else if (currentKeyAlias.size() == 1) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    currentKeyAlias.get(0).getAlias(),
                    "CurrentKeyAlias size is one. Will fetch keypair using this alias");
            Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper
                    .getKeyStoreFromDB(currentKeyAlias.get(0).getAlias());
            if (!keyFromDBStore.isPresent()) {
                LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.KEYFROMDB, keyFromDBStore.toString(),
                        "Key in DBStore does not exist for this alias. Throwing exception");
                throw new NoUniqueAliasException(KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                        KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());
            } else {
                LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.KEYFROMDB,
                        currentKeyAlias.get(0).getAlias(),
                        "Key in DBStore exists for this alias. Fetching Certificate.");
                KeyAlias fetchedKeyAlias = currentKeyAlias.get(0);
                alias = fetchedKeyAlias.getAlias();
                String certificateData = keyFromDBStore.get().getCertificateData();
                x509Cert = (X509Certificate) keymanagerUtil.convertToCertificate(certificateData);
            }
        } else if (currentKeyAlias.isEmpty()) {
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.CURRENTKEYALIAS,
                    String.valueOf(currentKeyAlias.size()),
                    "CurrentKeyAlias size is zero. Will create new Keypair for this applicationId, referenceId and timestamp");
            List<KeyAlias> keyAlias = keyAliasMap.get(KeymanagerConstant.KEYALIAS);
            if (!keyAlias.isEmpty()) {
                keyAlias.forEach(innerAlias -> {
                    String ksAlias = innerAlias.getAlias();
                    Optional<io.mosip.kernel.keymanagerservice.entity.KeyStore> keyFromDBStore = dbHelper
                            .getKeyStoreFromDB(ksAlias);
                    String masterKeyAlias = keyFromDBStore.get().getMasterAlias();
                    String privateKeyObj = keyFromDBStore.get().getPrivateKey();

                    if (ksAlias.equals(masterKeyAlias) || privateKeyObj.equals(KeymanagerConstant.KS_PK_NA)) {
                        LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.APPLICATIONID, null,
                                "Not Allowed to generate New Key Pair for other domains (Partner Certificate might have expired).");
                        throw new KeymanagerServiceException(
                                KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorCode(),
                                String.format(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorMessage(),
                                        "other domains, partner Certificate expired"));
                    }
                });
            }
            if (applicationId.equalsIgnoreCase(KeymanagerConstant.KERNEL_APP_ID)) {
                LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.KERNEL_APP_ID, null,
                        "Not Allowed to generate Base Key for Kernel App Id.");
                throw new KeymanagerServiceException(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorCode(),
                        String.format(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorMessage(),
                                "Kernel App Id"));
            }
            if (applicationId.equalsIgnoreCase(KeymanagerConstant.PARTNER_APP_ID)) {
                LOGGER.error(KeymanagerConstant.SESSIONID, KeymanagerConstant.KERNEL_APP_ID, null,
                        "Not Allowed to generate Keys for PARTNER App Id.");
                throw new KeymanagerServiceException(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorCode(),
                        String.format(KeymanagerErrorConstant.GENERATION_NOT_ALLOWED.getErrorMessage(),
                                "Partner App Id"));
            }
            Optional<KeyPolicy> keyPolicy = dbHelper.getKeyPolicy(applicationId);
            String encryptedPrivateKey;
            alias = UUID.randomUUID().toString();

            KeyPair keypair = keyGenerator.getAsymmetricKey();
            CertificateInfo<X509Certificate> certificateInfo = getCertificateFromHSM(applicationId, timeStamp,
                    KeymanagerConstant.EMPTY);

            String algName = certificateInfo.getCertificate().getPublicKey().getAlgorithm();
            CertificateInfo<X509Certificate> certInfo = algName.equals(KeymanagerConstant.ED25519_KEY_TYPE)
                    || algName.equals(KeymanagerConstant.EDDSA_KEY_TYPE)
                    ? getCertificateFromHSM(applicationId, timeStamp, KeymanagerConstant.X25519_ENC_KEY_REF_ID)
                    : certificateInfo;

            PrivateKey privateKey = keypair.getPrivate();
            X509Certificate hsmX509Cert = certInfo.getCertificate();
            PublicKey masterPublicKey = hsmX509Cert.getPublicKey();

            String masterAlias = certInfo.getAlias();
            LocalDateTime generationDateTime = timeStamp;
            LocalDateTime expiryDateTime = dbHelper.getExpiryPolicy(applicationId, generationDateTime,
                    keyAliasMap.get(KeymanagerConstant.KEYALIAS));
            /**
             * Before storing a keypair in db, will first encrypt its private key with
             * application's master public key from softhsm's/HSM's keystore
             */
            try {
                encryptedPrivateKey = CryptoUtil
                        .encodeToURLSafeBase64(keymanagerUtil.encryptKey(privateKey, masterPublicKey));
            } catch (InvalidDataException | InvalidKeyException | NullDataException | NullKeyException
                     | NullMethodException e) {
                throw new CryptoException(KeymanagerErrorConstant.CRYPTO_EXCEPTION.getErrorCode(),
                        KeymanagerErrorConstant.CRYPTO_EXCEPTION.getErrorMessage() + e.getErrorText());
            }

            PrivateKeyEntry signKeyEntry;
            if (masterPublicKey.getAlgorithm().equals(KeymanagerConstant.X25519_KEY_TYPE) || masterPublicKey.getAlgorithm().equals(KeymanagerConstant.XDH_ALGORITHM)) {
                String edSignMasterAlias = certificateInfo.getAlias();
                signKeyEntry = keyStore.getAsymmetricKey(edSignMasterAlias);
            } else {
                signKeyEntry = keyStore.getAsymmetricKey(masterAlias);
            }
            PrivateKey signPrivateKey = signKeyEntry.getPrivateKey();
            X509Certificate signCert = (X509Certificate) signKeyEntry.getCertificate();
            X500Principal signerPrincipal = signCert.getSubjectX500Principal();

            CertificateParameters certParams;
            if (sanHelper.hasSANappIdAndRefId(applicationId, referenceId)) {
                Map<String, String> altNamesMap = keymanagerUtil.getSanValues(applicationId, referenceId);
                certParams = keymanagerUtil.getCertificateParametersIncludeSAN(signerPrincipal, generationDateTime,
                        expiryDateTime, altNamesMap);
            } else {
                certParams = keymanagerUtil.getCertificateParameters(signerPrincipal, generationDateTime,
                        expiryDateTime);
            }
            certParams.setCommonName(applicationId + "-" + referenceId);
            x509Cert = (X509Certificate) CertificateUtility.generateX509Certificate(signPrivateKey, keypair.getPublic(),
                    certParams, signerPrincipal, signAlgorithm, keyStore.getKeystoreProviderName(),
                    KeymanagerConstant.ENCRYPTION_KEY);
            String certificateData = keymanagerUtil.getPEMFormatedData(x509Cert);
            dbHelper.storeKeyInDBStore(alias, masterAlias, certificateData, encryptedPrivateKey);
            String certThumbprint = cryptomanagerUtil.getCertificateThumbprintInHex(x509Cert);
            String uniqueValue = applicationId + KeymanagerConstant.UNDER_SCORE + referenceId
                    + KeymanagerConstant.UNDER_SCORE +
                    timeStamp.format(KeymanagerConstant.DATE_FORMATTER);
            LOGGER.info(KeymanagerConstant.SESSIONID, KeymanagerConstant.EMPTY, KeymanagerConstant.EMPTY,
                    "Unique Value formatter: " + uniqueValue);
            String uniqueIdentifier = keymanagerUtil.getUniqueIdentifier(uniqueValue);
            dbHelper.storeKeyInAlias(applicationId, generationDateTime, referenceId, alias, expiryDateTime,
                    certThumbprint, uniqueIdentifier);
            keymanagerUtil.destoryKey(privateKey);
        }
        return new CertificateInfo<>(alias, x509Cert);
    }
}
