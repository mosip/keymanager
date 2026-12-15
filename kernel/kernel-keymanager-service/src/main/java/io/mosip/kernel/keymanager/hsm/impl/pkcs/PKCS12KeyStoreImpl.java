package io.mosip.kernel.keymanager.hsm.impl.pkcs;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.InvalidAlgorithmParameterException;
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
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.UnrecoverableEntryException;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.security.auth.x500.X500Principal;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import io.mosip.kernel.core.keymanager.exception.KeystoreProcessingException;
import io.mosip.kernel.core.keymanager.exception.NoSuchSecurityProviderException;
import io.mosip.kernel.core.keymanager.model.CertificateParameters;
import io.mosip.kernel.core.keymanager.spi.ECKeyStore;
import io.mosip.kernel.core.logger.spi.Logger;
import io.mosip.kernel.keygenerator.bouncycastle.constant.KeyGeneratorExceptionConstant;
import io.mosip.kernel.keymanager.hsm.constant.KeymanagerConstant;
import io.mosip.kernel.keymanager.hsm.constant.KeymanagerErrorCode;
import io.mosip.kernel.keymanager.hsm.spi.AuthorityKeyStore;
import io.mosip.kernel.keymanager.hsm.util.AuthorityCertificateUtility;
import io.mosip.kernel.keymanager.hsm.util.CertificateUtility;
import io.mosip.kernel.keymanagerservice.dto.AuthorityCertificateParameters;
import io.mosip.kernel.keymanagerservice.constant.ECCurves;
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
public class PKCS12KeyStoreImpl implements ECKeyStore, AuthorityKeyStore {

	private static final Logger LOGGER = KeymanagerLogger.getLogger(PKCS12KeyStoreImpl.class);

	/**
	 * The type of keystore, e.g. PKCS11, BouncyCastleProvider
	 */
	private String keystoreType;

    /**
	 * Path of PKCS12 file of the Keystore in case of bouncy castle
	 * provider
	 */
    private String p12FilePath;
    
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

	/**
	 * Certificate Signing Algorithm
	 * 
	 */
	private String signAlgorithm;
	
	private String asymmetricECKeyAlgorithm;

	private Map<String, PrivateKeyEntry> privateKeyReferenceCache;
	
	private Map<String, SecretKey> secretKeyReferenceCache;

	/**
	 * The Keystore instance
	 */
	private KeyStore keyStore;

	private Provider provider = null;

	private char[] keystorePwdCharArr = null;
	
	private boolean enableKeyReferenceCache;
    
	private SecureRandom secureRandom;

	public PKCS12KeyStoreImpl(Map<String, String> params) throws Exception {
		LOGGER.warn("IT IS SUGGESTED NOT TO USE PKCS12 KEYSTORE TYPE IN PRODUCTION ENVIRONMENT");
        this.keystoreType = KeymanagerConstant.KEYSTORE_TYPE_PKCS12;
        this.p12FilePath = params.get(KeymanagerConstant.CONFIG_FILE_PATH);
        this.keystorePass = params.get(KeymanagerConstant.PKCS11_KEYSTORE_PASSWORD);
        this.symmetricKeyAlgorithm = params.get(KeymanagerConstant.SYM_KEY_ALGORITHM);
        this.symmetricKeyLength = Integer.valueOf(params.get(KeymanagerConstant.SYM_KEY_SIZE));
        this.asymmetricKeyAlgorithm = params.get(KeymanagerConstant.ASYM_KEY_ALGORITHM);
        this.asymmetricKeyLength = Integer.valueOf(params.get(KeymanagerConstant.ASYM_KEY_SIZE));
        this.signAlgorithm  = params.get(KeymanagerConstant.CERT_SIGN_ALGORITHM);
        this.enableKeyReferenceCache = Boolean.parseBoolean(params.get(KeymanagerConstant.FLAG_KEY_REF_CACHE));
		this.asymmetricECKeyAlgorithm = params.get(KeymanagerConstant.ASYM_KEY_EC_ALGORITHM);
		this.secureRandom = new SecureRandom();
		initKeystore();
		initKeyReferenceCache();
    }
    
    private void initKeystore() {
		keystorePwdCharArr = getKeystorePwd();
		provider = setupProvider();
		addProvider(provider);
		this.keyStore = getKeystoreInstance(keystoreType, p12FilePath, provider);
    }
    
    private void initKeyReferenceCache() {
		if(!enableKeyReferenceCache)
			return;
		this.secretKeyReferenceCache = new ConcurrentHashMap<>();
		this.privateKeyReferenceCache = new ConcurrentHashMap<>();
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


	private char[] getKeystorePwd() {
		if (keystorePass.trim().length() == 0){
			throw new KeystoreProcessingException(KeymanagerErrorCode.NOT_VALID_STORE_PASSWORD.getErrorCode(),
					KeymanagerErrorCode.NOT_VALID_STORE_PASSWORD.getErrorMessage());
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
	private Provider setupProvider() {
		// Adding BC provider because Certificate creation algorithm is not support by Sun Provider.
		return new BouncyCastleProvider();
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
	private KeyStore getKeystoreInstance(String keystoreType, String p12FilePath, Provider provider) {
		KeyStore mosipKeyStore = null;
		try {
			// Not adding Provider because BC provider is not allowing to add symmetric key in keystore file.
            mosipKeyStore = KeyStore.getInstance(keystoreType);
            Path path = Paths.get(p12FilePath);
            // if file is not available, it will get created when new key get created.
            if (!Files.exists(path)){
                mosipKeyStore.load(null, keystorePwdCharArr);
            } else {
                InputStream p12FileStream = new FileInputStream(p12FilePath);
                mosipKeyStore.load(p12FileStream, keystorePwdCharArr);
			}
			return mosipKeyStore;
		} catch (KeyStoreException | NoSuchAlgorithmException | CertificateException | IOException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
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
			key = keyStore.getKey(alias, keystorePwdCharArr);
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

		try {
            if (keyStore.entryInstanceOf(alias, PrivateKeyEntry.class)) {
                LOGGER.debug("sessionId", "KeyStoreImpl", "getAsymmetricKey", "alias is instanceof keystore");
                ProtectionParameter password = getPasswordProtection();
                PrivateKeyEntry asymmetricKey = (PrivateKeyEntry) keyStore.getEntry(alias, password);
                addPrivateKeyEntryToCache(alias, asymmetricKey);
                return asymmetricKey;
            } else {
                throw new NoSuchSecurityProviderException(KeymanagerErrorCode.NO_SUCH_ALIAS.getErrorCode(),
                        KeymanagerErrorCode.NO_SUCH_ALIAS.getErrorMessage() + alias);
            }
        } catch (NoSuchAlgorithmException | UnrecoverableEntryException | KeyStoreException e) {
            throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
                    KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
        } 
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
		
        try {
            if (keyStore.entryInstanceOf(alias, SecretKeyEntry.class)) {
                ProtectionParameter password = getPasswordProtection();
                SecretKeyEntry retrivedSecret = (SecretKeyEntry) keyStore.getEntry(alias, password);
                addSecretKeyToCache(alias, retrivedSecret.getSecretKey());
                return retrivedSecret.getSecretKey();
            } else {
                throw new NoSuchSecurityProviderException(KeymanagerErrorCode.NO_SUCH_ALIAS.getErrorCode(),
                        KeymanagerErrorCode.NO_SUCH_ALIAS.getErrorMessage() + alias);
            }
        } catch (NoSuchAlgorithmException | UnrecoverableEntryException | KeyStoreException e) {
            throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
                    KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
        } 			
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

	/**
	 * Sets keystore
	 * 
	 * @param keyStore
	 *            keyStore
	 */
	public void setKeyStore(KeyStore keyStore) {
		this.keyStore = keyStore;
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
		X509Certificate x509Cert;
		if (keyPair.getPrivate().getAlgorithm().equalsIgnoreCase(KeymanagerConstant.ED25519_KEY_TYPE)
				|| keyPair.getPrivate().getAlgorithm().equalsIgnoreCase(io.mosip.kernel.keymanagerservice.constant.KeymanagerConstant.EDDSA_KEY_TYPE)) {
			x509Cert = CertificateUtility.generateX509Certificate(signPrivateKey, keyPair.getPublic(), certParams,
					signerPrincipal, signAlgorithm, provider.getName());
		} else if (keyPair.getPrivate().getAlgorithm().equalsIgnoreCase(io.mosip.kernel.keymanagerservice.constant.KeymanagerConstant.X25519_KEY_TYPE)
				|| keyPair.getPrivate().getAlgorithm().equalsIgnoreCase(io.mosip.kernel.keymanagerservice.constant.KeymanagerConstant.XDH_ALGORITHM)) {
			try {
				Provider sunEcProvider = KeyPairGenerator.getInstance(KeymanagerConstant.ED25519_KEY_TYPE).getProvider();
				x509Cert = CertificateUtility.generateX509Certificate(signPrivateKey, keyPair.getPublic(), certParams,
						signerPrincipal, signAlgorithm, sunEcProvider.getName());
			} catch (NoSuchAlgorithmException e) {
				throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
						KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
			}
		} else {
			x509Cert = CertificateUtility.generateX509Certificate(signPrivateKey, keyPair.getPublic(), certParams,
					signerPrincipal, signAlgorithm, provider.getName());
		}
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
		List<String> ecCurvesList = Stream.of(ECCurves.values()).filter(value -> !value.name().equals(ECCurves.ED25519.name()))
									.map(value -> value.toString().toLowerCase())
									.collect(Collectors.toList());
		if (KeymanagerConstant.RSA_KEY_TYPE.equals(keyType))
			return generateRSAKeyPair();
		else if (ecCurvesList.contains(keyType.toLowerCase()))
			return generateECKeyPair(keyType);
		else if (KeymanagerConstant.ED25519_KEY_TYPE.equalsIgnoreCase(keyType))
			return generateEd25519KeyPair();
		else if (io.mosip.kernel.keymanagerservice.constant.KeymanagerConstant.X25519_KEY_TYPE.equals(keyType))
			return generateX25519KeyPair();
			
		throw new io.mosip.kernel.core.exception.NoSuchAlgorithmException(
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorCode(),
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorMessage()); 
	}

	private KeyPair generateRSAKeyPair() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance(KeymanagerConstant.RSA_KEY_TYPE, provider);
			generator.initialize(asymmetricKeyLength, secureRandom);
			return generator.generateKeyPair();
		} catch (java.security.NoSuchAlgorithmException e) {
			throw new io.mosip.kernel.core.exception.NoSuchAlgorithmException(
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorCode(),
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorMessage(), e);
		}
	}

	private KeyPair generateECKeyPair(String ecCurveName) {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance(asymmetricECKeyAlgorithm, provider);
			generator.initialize(new ECGenParameterSpec(ecCurveName), secureRandom);
			return generator.generateKeyPair();
		} catch (java.security.NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
			throw new io.mosip.kernel.core.exception.NoSuchAlgorithmException(
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorCode(),
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorMessage(), e);
		}
	}

	private KeyPair generateEd25519KeyPair() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance(KeymanagerConstant.ED25519_KEY_TYPE, KeymanagerConstant.SUNEC_PROVIDER);
			return generator.generateKeyPair();
		} catch (NoSuchAlgorithmException | NoSuchProviderException e) {
			throw new io.mosip.kernel.core.exception.NoSuchAlgorithmException(
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorCode(),
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorMessage(), e);
		}
	}

	private KeyPair generateX25519KeyPair() {
		try {
			String x25519KeyType = io.mosip.kernel.keymanagerservice.constant.KeymanagerConstant.X25519_KEY_TYPE;
			// Pinned to SunEC (not the class's BouncyCastle provider) to match generateEd25519KeyPair:
			KeyPairGenerator generator = KeyPairGenerator.getInstance(x25519KeyType, KeymanagerConstant.SUNEC_PROVIDER);
			generator.initialize(new NamedParameterSpec(x25519KeyType), secureRandom);
			return generator.generateKeyPair();
		} catch (NoSuchAlgorithmException | NoSuchProviderException | InvalidAlgorithmParameterException e) {
			throw new io.mosip.kernel.core.exception.NoSuchAlgorithmException(
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorCode(),
					KeyGeneratorExceptionConstant.MOSIP_NO_SUCH_ALGORITHM_EXCEPTION.getErrorMessage(), e);
		}
	}
    
    private void storeCertificate(String alias, Certificate[] chain, PrivateKey privateKey) {
		PrivateKeyEntry privateKeyEntry = new PrivateKeyEntry(privateKey, chain);
		ProtectionParameter password = getPasswordProtection();
		try {
            keyStore.setEntry(alias, privateKeyEntry, password);
            storeKeyInFile();
		} catch (KeyStoreException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage());
		}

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
            keyStore.setEntry(alias, secret, password);
            storeKeyInFile();
		} catch (KeyStoreException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
	}
	
	private SecretKey generateSymmetricKey() {
		try {
			KeyGenerator generator = KeyGenerator.getInstance(symmetricKeyAlgorithm, provider);
			SecureRandom random = new SecureRandom();
			generator.init(symmetricKeyLength, random);
			return generator.generateKey();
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
            keyStore.setEntry(alias, privateKeyEntry, password);
            storeKeyInFile();
		} catch (KeyStoreException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
	}

	@Override
	public String getKeystoreProviderName() {
		if (Objects.nonNull(keyStore)) {
			return provider.getName();
		}
		throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_NOT_INSTANTIATED.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_NOT_INSTANTIATED.getErrorMessage());
	}

	private PasswordProtection getPasswordProtection() {
		if (keystorePwdCharArr == null) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.NOT_VALID_STORE_PASSWORD.getErrorCode(),
					KeymanagerErrorCode.NOT_VALID_STORE_PASSWORD.getErrorMessage());
		}
		return new PasswordProtection(keystorePwdCharArr);
    }
    
    private void storeKeyInFile(){
        try {
            Path parentPath = Paths.get(p12FilePath).getParent();
            // Creating the directories if not available.
            if (parentPath != null && !Files.exists(parentPath)) {
                Files.createDirectories(parentPath);
            }
			OutputStream outputStream = null;
			if (keyStore.getType().equals(KeymanagerConstant.KEYSTORE_TYPE_PKCS12)) {
				outputStream = new FileOutputStream(p12FilePath);
			}
            keyStore.store(outputStream, keystorePwdCharArr);
        } catch (KeyStoreException | NoSuchAlgorithmException | CertificateException | IOException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.KEYSTORE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
	}

	@Override
	public void generateAndStoreAsymmetricKey(String alias, String signKeyAlias, CertificateParameters certParams, String ecCurve) {
		generateAndStoreAsymKey(alias, signKeyAlias, certParams, ecCurve);
	}

	/* @Override
	public void generateAndStoreEDAsymmetricKey(String alias, String signKeyAlias, CertificateParameters certParams) {
		generateAndStoreAsymmetricKey(alias, signKeyAlias, certParams, KeymanagerConstant.ED25519_KEY_TYPE);
	} */
	
}
