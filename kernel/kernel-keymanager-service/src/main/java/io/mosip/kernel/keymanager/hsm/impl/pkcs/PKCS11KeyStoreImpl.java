package io.mosip.kernel.keymanager.hsm.impl.pkcs;

import java.io.IOException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidParameterException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStore.PasswordProtection;
import java.security.KeyStore.PrivateKeyEntry;
import java.security.KeyStore.ProtectionParameter;
import java.security.KeyStore.SecretKeyEntry;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.UnrecoverableEntryException;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.LocalDateTime;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.security.auth.x500.X500Principal;

import io.mosip.kernel.core.keymanager.exception.KeystoreProcessingException;
import io.mosip.kernel.core.keymanager.exception.NoSuchSecurityProviderException;
import io.mosip.kernel.core.keymanager.model.CertificateParameters;
import io.mosip.kernel.core.keymanager.spi.ECKeyStore;
import io.mosip.kernel.core.logger.spi.Logger;
import io.mosip.kernel.core.util.DateUtils2;
import io.mosip.kernel.keygenerator.bouncycastle.constant.KeyGeneratorExceptionConstant;
import io.mosip.kernel.keymanager.hsm.constant.KeymanagerConstant;
import io.mosip.kernel.keymanager.hsm.constant.KeymanagerErrorCode;
import io.mosip.kernel.keymanager.hsm.spi.AuthorityKeyStore;
import io.mosip.kernel.keymanager.hsm.util.AuthorityCertificateUtility;
import io.mosip.kernel.keymanager.hsm.util.CertificateUtility;
import io.mosip.kernel.keymanager.hsm.util.FallbackX509CertificateProvider;
import io.mosip.kernel.keymanagerservice.dto.AuthorityCertificateParameters;
import io.mosip.kernel.keymanagerservice.logger.KeymanagerLogger;

/**
 * HSM Keymanager implementation based on OpenDNSSEC that handles and stores
 * its cryptographic keys via the PKCS#11 interface. This is a software
 * implementation of a generic cryptographic device. SoftHSM can work with other
 * cryptographic device because of the PKCS#11 interface.
 * 
 * @author Mahammed Taheer
 * @since 1.1.4
 *
 */
public class PKCS11KeyStoreImpl implements ECKeyStore, AuthorityKeyStore {

	private static final Logger LOGGER = KeymanagerLogger.getLogger(PKCS11KeyStoreImpl.class);

	/**
	 * The type of keystore, e.g. PKCS11, BouncyCastleProvider
	 */
	private String keystoreType;

    /**
	 * Path of HSM PKCS11 config file 
	 * 
	 */
    private String configPath;
    
	/**
	 * The passkey for Keystore
	 */
	private String keystorePass;

	/**
	 * Symmetric key algorithm Name
	 */
	private String symmetricKeyAlgorithm;

	/**
	 * Symmetric key length
	 */
	private int symmetricKeyLength;

	/**
	 * Asymmetric key algorithm Name
	 */
	private String asymmetricKeyAlgorithm;

	/**
	 * Asymmetric key length
	 */
	private int asymmetricKeyLength;

	private String asymmetricECKeyAlgorithm;

	/**
	 * Certificate Signing Algorithm
	 * 
	 */
	private String signAlgorithm;

	private boolean enableKeyReferenceCache;

	private Map<String, PrivateKeyEntry> privateKeyReferenceCache;

	private Map<String, SecretKey> secretKeyReferenceCache;

	/**
	 * The Keystore instance
	 */
	private KeyStore keyStore;

	private Provider provider = null;

	private LocalDateTime lastProviderLoadedTime;

	private static final int PROVIDER_ALLOWED_RELOAD_INTERVEL_IN_SECONDS = 60;

	private static final int NO_OF_RETRIES = 3;

    private char[] keystorePwdCharArr = null;
    
	private SecureRandom secureRandom;

	public PKCS11KeyStoreImpl(Map<String, String> params) throws Exception {
        this.keystoreType = KeymanagerConstant.KEYSTORE_TYPE_PKCS11;
        this.configPath = params.get(KeymanagerConstant.CONFIG_FILE_PATH);
        this.keystorePass = params.get(KeymanagerConstant.PKCS11_KEYSTORE_PASSWORD);
        this.symmetricKeyAlgorithm = params.get(KeymanagerConstant.SYM_KEY_ALGORITHM);
        this.symmetricKeyLength = Integer.valueOf(params.get(KeymanagerConstant.SYM_KEY_SIZE));
        this.asymmetricKeyAlgorithm = params.get(KeymanagerConstant.ASYM_KEY_ALGORITHM);
        this.asymmetricKeyLength = Integer.valueOf(params.get(KeymanagerConstant.ASYM_KEY_SIZE));
		this.signAlgorithm = params.get(KeymanagerConstant.CERT_SIGN_ALGORITHM);
		this.enableKeyReferenceCache = Boolean.parseBoolean(params.get(KeymanagerConstant.FLAG_KEY_REF_CACHE));
		this.asymmetricECKeyAlgorithm = params.get(KeymanagerConstant.ASYM_KEY_EC_ALGORITHM);
		initKeystore();
    }
    
    private void initKeystore() {
        // SunPKCS11 parses certificates with the default X.509 factory; make it tolerant of explicit EC parameters.
        FallbackX509CertificateProvider.register();
        initKeyReferenceCache();
		keystorePwdCharArr = getKeystorePwd();
		provider = setupProvider(configPath);
		addProvider(provider);
		this.keyStore = getKeystoreInstance(keystoreType, provider);
		lastProviderLoadedTime = DateUtils2.getUTCCurrentDateTime();
		this.secureRandom = getSecureRandom();
		
    }

	private SecureRandom getSecureRandom() {
		try {
			return SecureRandom.getInstance(KeymanagerConstant.KEYSTORE_TYPE_PKCS11, provider);
		} catch (NoSuchAlgorithmException e) {
			// ignoring this exception, because SecureRandom will be initialised with no argument (defaults to SHA1PRNG) 
		}
		return new SecureRandom();
	}

	private char[] getKeystorePwd() {
		if (keystorePass.trim().length() == 0){
			return null;
		}
		return keystorePass.toCharArray();
	}

	/**
	 * Setup a new SunPKCS11 provider
	 * 
	 * @param configPath  The path of config file or keyStore in case of bouncycastle
	 *            provider
	 * @return Provider
	 */
	private synchronized Provider setupProvider(String configPath) {
		
		try {
			Provider sunPKCS11Provider = Security.getProvider(KeymanagerConstant.SUN_PKCS11_PROVIDER);
			if(sunPKCS11Provider == null)
				throw new ProviderException("SunPKCS11 provider not found");
			return sunPKCS11Provider.configure(configPath);
		} catch (ProviderException | InvalidParameterException providerException ) {
			throw new NoSuchSecurityProviderException(KeymanagerErrorCode.INVALID_CONFIG_FILE.getErrorCode(),
					KeymanagerErrorCode.INVALID_CONFIG_FILE.getErrorMessage(), providerException);
		}
	}

	/**
	 * Adds a provider to the next position available.
	 * 
	 * If there is a security manager, the
	 * java.lang.SecurityManager.checkSecurityAccess method is called with the
	 * "insertProvider" permission target name to see if it's ok to add a new
	 * provider. If this permission check is denied, checkSecurityAccess is called
	 * again with the "insertProvider."+provider.getName() permission target name.
	 * If both checks are denied, a SecurityException is thrown.
	 * 
	 * @param provider
	 *            the provider to be added
	 */
	private void addProvider(Provider provider) {

		// removing the provider before adding to providers list to avoid collusion. 
		Security.removeProvider(provider.getName());
		if (-1 == Security.addProvider(provider)) {
			throw new NoSuchSecurityProviderException(KeymanagerErrorCode.NO_SUCH_SECURITY_PROVIDER.getErrorCode(),
					KeymanagerErrorCode.NO_SUCH_SECURITY_PROVIDER.getErrorMessage());
		}
	}

	/**
	 * Returns a keystore object of the specified type.
	 * 
	 * A new KeyStore object encapsulating the KeyStoreSpi implementation from the
	 * specified Provider object is returned. Note that the specified Provider
	 * object does not have to be registered in the provider list.
	 * 
	 * Loads this KeyStore for PKCS11 instance.
	 * 
	 * @param keystoreType
	 *            the type of keystore
	 * @param provider
	 *            provider
	 * @return a keystore object of the specified type.
	 */
	private KeyStore getKeystoreInstance(String keystoreType, Provider provider) {
		KeyStore mosipKeyStore = null;
		try {
			mosipKeyStore = KeyStore.getInstance(keystoreType, provider);
			mosipKeyStore.load(null, keystorePwdCharArr);
		} catch (KeyStoreException | NoSuchAlgorithmException | CertificateException | IOException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
		return mosipKeyStore;
	}

	/*
	 * (non-Javadoc)
	 * 
	 * @see io.mosip.kernel.core.keymanager.spi.SofthsmKeystore#getAllAlias()
	 */
	@Override
	public List<String> getAllAlias() {
		Enumeration<String> enumeration = null;
		try {
			enumeration = keyStore.aliases();
		} catch (KeyStoreException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
		return Collections.list(enumeration);
	}

	/*
	 * (non-Javadoc)
	 * 
	 * @see
	 * io.mosip.kernel.core.keymanager.spi.SofthsmKeystore#getKey(java.lang.String)
	 */
	@Override
	public Key getKey(String alias) {
		Key key = null;
		try {
			long startTime = System.currentTimeMillis();
			key = keyStore.getKey(alias, keystorePwdCharArr);
			LOGGER.debug("sessionId", "KeyStoreImpl","getKey", "HSM interaction time(ms): " + (System.currentTimeMillis() - startTime));
		} catch (UnrecoverableKeyException | KeyStoreException | NoSuchAlgorithmException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
		return key;
	}

	/*
	 * (non-Javadoc)
	 * 
	 * @see
	 * io.mosip.kernel.core.keymanager.spi.SofthsmKeystore#getAsymmetricKey(java.
	 * lang.String)
	 */
	@SuppressWarnings("findsecbugs:HARD_CODE_PASSWORD")
	@Override
	public PrivateKeyEntry getAsymmetricKey(String alias) {
		PrivateKeyEntry privateKeyEntry = getPrivateKeyEntryFromCache(alias);
		if(privateKeyEntry != null)
			return privateKeyEntry;

		int i = 0;
		boolean isException = false;
		String expMessage = "";
		Exception exp = null;
		do {
			try {
				long startTime = System.currentTimeMillis();
				boolean isPrivateKeyEntry = keyStore.entryInstanceOf(alias, PrivateKeyEntry.class);
				if (isPrivateKeyEntry) {
					LOGGER.debug("sessionId", "KeyStoreImpl", "getAsymmetricKey", "alias is instanceof keystore");
					ProtectionParameter password = getPasswordProtection();
					privateKeyEntry = (PrivateKeyEntry) keyStore.getEntry(alias, password);
					LOGGER.debug("sessionId", "KeyStoreImpl","getAsymmetricKey", "HSM interaction time(ms): " + (System.currentTimeMillis() - startTime));
					if (privateKeyEntry != null) {
						LOGGER.debug("sessionId", "KeyStoreImpl", "getAsymmetricKey", "privateKeyEntry is not null");
						break;
					}
				} else {
					LOGGER.debug("sessionId", "KeyStoreImpl","getAsymmetricKey", "HSM interaction time(ms): " + (System.currentTimeMillis() - startTime));
					throw new NoSuchSecurityProviderException(KeymanagerErrorCode.NO_SUCH_ALIAS.getErrorCode(),
							KeymanagerErrorCode.NO_SUCH_ALIAS.getErrorMessage() + alias);
				}
			} catch (NoSuchAlgorithmException | UnrecoverableEntryException e) {
				throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
						KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
			} catch (KeyStoreException kse) {
				isException = true;
				expMessage = kse.getMessage();
				exp = kse;
				LOGGER.debug("sessionId", "KeyStoreImpl", "getAsymmetricKey", expMessage);
			}
			if (isException) {
				reloadProvider();
				isException = false;
			}
		} while (i++ < NO_OF_RETRIES);
		if (Objects.isNull(privateKeyEntry)) {
			LOGGER.debug("sessionId", "KeyStoreImpl", "getAsymmetricKey", "privateKeyEntry is null");
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + expMessage, exp);
		}
		addPrivateKeyEntryToCache(alias, privateKeyEntry);
		return privateKeyEntry;
	}

	private synchronized void reloadProvider() {
		LOGGER.info("sessionId", "KeyStoreImpl", "KeyStoreImpl", "reloading provider");
		if(DateUtils2.getUTCCurrentDateTime().isBefore(
				lastProviderLoadedTime.plusSeconds(PROVIDER_ALLOWED_RELOAD_INTERVEL_IN_SECONDS))) {
			LOGGER.warn("sessionId", "KeyStoreImpl", "reloadProvider", 
				"Last time successful reload done on " + lastProviderLoadedTime.toString() + 
					", so reloading not done before interval of " + 
					PROVIDER_ALLOWED_RELOAD_INTERVEL_IN_SECONDS + " sec");
			return;
		}
		String existingProviderName = null;
		if (Objects.nonNull(provider))
			existingProviderName = provider.getName();
		provider = setupProvider(configPath);
		if(existingProviderName != null)
			Security.removeProvider(existingProviderName);
		addProvider(provider);
		this.keyStore = getKeystoreInstance(keystoreType, provider);
		lastProviderLoadedTime = DateUtils2.getUTCCurrentDateTime();
	}

	/*
	 * (non-Javadoc)
	 * 
	 * @see
	 * io.mosip.kernel.core.keymanager.spi.SofthsmKeystore#getPrivateKey(java.lang.
	 * String)
	 */
	@Override
	public PrivateKey getPrivateKey(String alias) {
		PrivateKeyEntry privateKeyEntry = getAsymmetricKey(alias);
		return privateKeyEntry.getPrivateKey();
	}

	/*
	 * (non-Javadoc)
	 * 
	 * @see
	 * io.mosip.kernel.core.keymanager.spi.SofthsmKeystore#getPublicKey(java.lang.
	 * String)
	 */
	@Override
	public PublicKey getPublicKey(String alias) {
		PrivateKeyEntry privateKeyEntry = getAsymmetricKey(alias);
		Certificate[] certificates = privateKeyEntry.getCertificateChain();
		return certificates[0].getPublicKey();
	}

	/*
	 * (non-Javadoc)
	 * 
	 * @see
	 * io.mosip.kernel.core.keymanager.spi.SofthsmKeystore#getCertificate(java.lang.
	 * String)
	 */
	@Override
	public X509Certificate getCertificate(String alias) {
		PrivateKeyEntry privateKeyEntry = getAsymmetricKey(alias);
		X509Certificate[] certificates = (X509Certificate[]) privateKeyEntry.getCertificateChain();
		return certificates[0];
	}

	/*
	 * (non-Javadoc)
	 * 
	 * @see
	 * io.mosip.kernel.core.keymanager.spi.SofthsmKeystore#getSymmetricKey(java.lang
	 * .String)
	 */
	@SuppressWarnings("findsecbugs:HARD_CODE_PASSWORD")
	@Override
	public SecretKey getSymmetricKey(String alias) {
		SecretKey secretKey = getSecretKeyFromCache(alias);
		if(secretKey != null)
			return secretKey;

		int i = 0;
		boolean isException = false;
		String expMessage = "";
		Exception exp = null;
		do {
			try {
				long startTime = System.currentTimeMillis();
				boolean isSecretKeyEntry = keyStore.entryInstanceOf(alias, SecretKeyEntry.class);
				if (isSecretKeyEntry) {
					ProtectionParameter password = getPasswordProtection();
					SecretKeyEntry retrivedSecret = (SecretKeyEntry) keyStore.getEntry(alias, password);
					LOGGER.debug("sessionId", "KeyStoreImpl","getSymmetricKey", "HSM interaction time(ms): " + (System.currentTimeMillis() - startTime));
					secretKey = retrivedSecret.getSecretKey();
					if (secretKey != null) {
						LOGGER.debug("sessionId", "KeyStoreImpl", "getSymmetricKey", "secretKey is not null");
						break;
					}
				} else {
					LOGGER.debug("sessionId", "KeyStoreImpl","getSymmetricKey", "HSM interaction time(ms): " + (System.currentTimeMillis() - startTime));
					throw new NoSuchSecurityProviderException(KeymanagerErrorCode.NO_SUCH_ALIAS.getErrorCode(),
							KeymanagerErrorCode.NO_SUCH_ALIAS.getErrorMessage() + alias);
				}
			} catch (NoSuchAlgorithmException | UnrecoverableEntryException e) {
				throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
						KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
			} catch (KeyStoreException kse) {
				isException = true;
				expMessage = kse.getMessage();
				exp = kse;
				LOGGER.debug("sessionId", "KeyStoreImpl", "getSymmetricKey", expMessage);
			}
			if (isException) {
				reloadProvider();
				isException = false;
			}
		} while (i++ < NO_OF_RETRIES);
		if (Objects.isNull(secretKey)) {
			LOGGER.debug("sessionId", "KeyStoreImpl", "getSymmetricKey", "secretKey is null");
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + expMessage, exp);
		}
		addSecretKeyToCache(alias, secretKey);
		return secretKey;
	}

	/*
	 * (non-Javadoc)
	 * 
	 * @see io.mosip.kernel.core.keymanager.spi.SofthsmKeystore#deleteKey(java.lang.
	 * String)
	 */
	@Override
	public void deleteKey(String alias) {
		try {
			keyStore.deleteEntry(alias);
		} catch (KeyStoreException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
	}

	private void storeCertificate(String alias, Certificate[] chain, PrivateKey privateKey) {
		PrivateKeyEntry privateKeyEntry = new PrivateKeyEntry(privateKey, chain);
		ProtectionParameter password = getPasswordProtection();
		try {
			long startTime = System.currentTimeMillis();
			keyStore.setEntry(alias, privateKeyEntry, password);
			keyStore.store(null, keystorePwdCharArr);
			LOGGER.debug("sessionId", "KeyStoreImpl","storeCertificate", "HSM interaction time(ms): " + (System.currentTimeMillis() - startTime));
		} catch (KeyStoreException | NoSuchAlgorithmException | CertificateException | IOException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage());
		}

	}

	/*
	 * (non-Javadoc)
	 * 
	 * @see
	 * io.mosip.kernel.core.keymanager.spi.SofthsmKeystore#storeAsymmetricKey(java.
	 * security.KeyPair, java.lang.String)
	 */
	@SuppressWarnings("findsecbugs:HARD_CODE_PASSWORD")
	@Override
	public void generateAndStoreAsymmetricKey(String alias, String signKeyAlias, CertificateParameters certParams) {
		generateAndStoreAsymKey(alias, signKeyAlias, certParams, KeymanagerConstant.RSA_KEY_TYPE);
	}

	private void generateAndStoreAsymKey(String alias, String signKeyAlias, CertificateParameters certParams, String keyType) {
		KeyPair keyPair = null;
		PrivateKey signPrivateKey = null;
		X500Principal signerPrincipal = null;
		if (Objects.nonNull(signKeyAlias)) {
			PrivateKeyEntry signKeyEntry = getAsymmetricKey(signKeyAlias);
			signPrivateKey = signKeyEntry.getPrivateKey();
			X509Certificate signCert = (X509Certificate) signKeyEntry.getCertificate();
			signerPrincipal = signCert.getSubjectX500Principal();
			keyPair = generateKeyPair(keyType); // To avoid key generation in HSM.
		} else {
			keyPair = generateKeyPair(keyType);
			signPrivateKey = keyPair.getPrivate();
		}
		X509Certificate x509Cert = CertificateUtility.generateX509Certificate(signPrivateKey, keyPair.getPublic(), certParams, 
									signerPrincipal, signAlgorithm, provider.getName());
		X509Certificate[] chain = new X509Certificate[] {x509Cert};
		storeCertificate(alias, chain, keyPair.getPrivate());
	} 

	@Override
	public void generateAndStoreAuthorityAsymmetricKey(String alias, String signKeyAlias,
			AuthorityCertificateParameters certParams, String keyType) {
		KeyPair keyPair = generateKeyPair(keyType);
		PrivateKey signPrivateKey = keyPair.getPrivate();
		X509Certificate signerCert = null;
		if (Objects.nonNull(signKeyAlias)) {
			PrivateKeyEntry signKeyEntry = getAsymmetricKey(signKeyAlias);
			signPrivateKey = signKeyEntry.getPrivateKey();
			signerCert = (X509Certificate) signKeyEntry.getCertificate();
		}
		X509Certificate x509Cert = AuthorityCertificateUtility.generateAuthorityX509Certificate(signPrivateKey,
				signerCert, keyPair.getPublic(), certParams, provider.getName());
		storeCertificate(alias, new X509Certificate[] { x509Cert }, keyPair.getPrivate());
	}

	private KeyPair generateKeyPair(String keyType) {
		if (KeymanagerConstant.RSA_KEY_TYPE.equals(keyType))
			return generateRSAKeyPair();

		return generateECKeyPair(keyType);
	}
	/*
	 * (non-Javadoc)
	 * 
	 * @see
	 * io.mosip.kernel.core.keymanager.spi.SofthsmKeystore#storeSymmetricKey(javax.
	 * crypto.SecretKey, java.lang.String)
	 */
	@SuppressWarnings("findsecbugs:HARD_CODE_PASSWORD")
	@Override
	public void generateAndStoreSymmetricKey(String alias) {
		SecretKey secretKey = generateSymmetricKey();
		SecretKeyEntry secret = new SecretKeyEntry(secretKey);
		ProtectionParameter password = getPasswordProtection();
		try {
			long startTime = System.currentTimeMillis();
			keyStore.setEntry(alias, secret, password);
			keyStore.store(null, keystorePwdCharArr);
			LOGGER.debug("sessionId", "KeyStoreImpl","generateAndStoreSymmetricKey", "HSM interaction time(ms): " + (System.currentTimeMillis() - startTime));
		} catch (KeyStoreException | NoSuchAlgorithmException | CertificateException | IOException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
	}

	private KeyPair generateRSAKeyPair() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance(KeymanagerConstant.RSA_KEY_TYPE, provider);
			generator.initialize(asymmetricKeyLength, secureRandom);
			long startTime = System.currentTimeMillis();
			KeyPair keyPair = generator.generateKeyPair();
			LOGGER.debug("sessionId", "KeyStoreImpl","generateRSAKeyPair", "HSM interaction time(ms): " + (System.currentTimeMillis() - startTime));
			return keyPair;
		} catch (java.security.NoSuchAlgorithmException e) {
			throw new io.mosip.kernel.core.exception.NoSuchAlgorithmException(
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorCode(),
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorMessage(), e);
		}
	}

	private KeyPair generateECKeyPair(String ecCurve) {
		try {
			if (ecCurve.equals(KeymanagerConstant.ED25519_KEY_TYPE)) {
				throw new KeystoreProcessingException(KeymanagerErrorCode.ALGORITHM_NOT_SUPPORTED.getErrorCode(),
					KeymanagerErrorCode.ALGORITHM_NOT_SUPPORTED.getErrorMessage());
			}
			KeyPairGenerator generator = KeyPairGenerator.getInstance(asymmetricECKeyAlgorithm, provider);
			generator.initialize(new ECGenParameterSpec(ecCurve), secureRandom);
			long startTime = System.currentTimeMillis();
			KeyPair keyPair = generator.generateKeyPair();
			LOGGER.debug("sessionId", "KeyStoreImpl","generateECKeyPair", "HSM interaction time(ms): " + (System.currentTimeMillis() - startTime));
			return keyPair;
		} catch (java.security.NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
			throw new io.mosip.kernel.core.exception.NoSuchAlgorithmException(
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorCode(),
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorMessage(), e);
		}
	}

	private SecretKey generateSymmetricKey() {
		try {
			KeyGenerator generator = KeyGenerator.getInstance(symmetricKeyAlgorithm, provider);
			generator.init(symmetricKeyLength, secureRandom);
			long startTime = System.currentTimeMillis();
			SecretKey secretKey = generator.generateKey();
			LOGGER.debug("sessionId", "KeyStoreImpl","generateSymmetricKey", "HSM interaction time(ms): " + (System.currentTimeMillis() - startTime));
			return secretKey;
		} catch (java.security.NoSuchAlgorithmException e) {
			throw new io.mosip.kernel.core.exception.NoSuchAlgorithmException(
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorCode(),
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorMessage(), e);
		}

	}

	@Override
	public void storeCertificate(String alias, PrivateKey privateKey, Certificate certificate) {
		try {
			PrivateKeyEntry privateKeyEntry = new PrivateKeyEntry(privateKey, new Certificate[] {certificate});
			ProtectionParameter password = getPasswordProtection();
			long startTime = System.currentTimeMillis();
			keyStore.setEntry(alias, privateKeyEntry, password);
			keyStore.store(null, keystorePwdCharArr);
			LOGGER.debug("sessionId", "KeyStoreImpl","storeCertificate", "HSM interaction time(ms): " + (System.currentTimeMillis() - startTime));
		} catch (KeyStoreException | NoSuchAlgorithmException | CertificateException | IOException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
	}

	@Override
	public String getKeystoreProviderName() {
		if (Objects.nonNull(keyStore)) {
			return keyStore.getProvider().getName();
		}
		throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_NOT_INSTANTIATED.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_NOT_INSTANTIATED.getErrorMessage());
	}

	private PasswordProtection getPasswordProtection() {
		if (keystorePwdCharArr == null) {
			return null;
		}
		return new PasswordProtection(keystorePwdCharArr);
	}

	private void initKeyReferenceCache() {
		if(!enableKeyReferenceCache)
			return;
		this.privateKeyReferenceCache = new ConcurrentHashMap<>();
		this.secretKeyReferenceCache = new ConcurrentHashMap<>();
	}

	private void addPrivateKeyEntryToCache(String alias, PrivateKeyEntry privateKeyEntry) {
		if(!enableKeyReferenceCache)
			return;
		LOGGER.debug("sessionId", "KeyStoreImpl", "addPrivateKeyEntryToCache", 
			"Adding private key reference to map for alias " + alias);
		this.privateKeyReferenceCache.put(alias, privateKeyEntry);
	}

	private PrivateKeyEntry getPrivateKeyEntryFromCache(String alias) {
		if(!enableKeyReferenceCache)
			return null;
		return this.privateKeyReferenceCache.get(alias);
	}

	private void addSecretKeyToCache(String alias, SecretKey secretKey) {
		if(!enableKeyReferenceCache)
			return;
		LOGGER.debug("sessionId", "KeyStoreImpl", "addSecretKeyToCache", 
			"Adding secretKey reference to map for alias " + alias);
		this.secretKeyReferenceCache.put(alias, secretKey);
	}

	private SecretKey getSecretKeyFromCache(String alias) {
		if(!enableKeyReferenceCache)
			return null;
		return this.secretKeyReferenceCache.get(alias);
	}

	@Override
	public void generateAndStoreAsymmetricKey(String alias, String signKeyAlias, CertificateParameters certParams, String ecCurve) {
		generateAndStoreAsymKey(alias, signKeyAlias, certParams, ecCurve);
	}

	/* @Override
	public void generateAndStoreEDAsymmetricKey(String alias, String signKeyAlias, CertificateParameters certParams) {
		throw new KeystoreProcessingException(KeymanagerErrorCode.ALGORITHM_NOT_SUPPORTED.getErrorCode(),
					KeymanagerErrorCode.ALGORITHM_NOT_SUPPORTED.getErrorMessage());
	} */
}
