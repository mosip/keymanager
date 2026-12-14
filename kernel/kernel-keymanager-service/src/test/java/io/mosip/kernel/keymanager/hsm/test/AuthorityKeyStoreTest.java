package io.mosip.kernel.keymanager.hsm.test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.nio.file.Files;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.springframework.test.util.ReflectionTestUtils;

import io.mosip.kernel.core.keymanager.exception.KeystoreProcessingException;
import io.mosip.kernel.keymanager.hsm.impl.KeyStoreImpl;
import io.mosip.kernel.keymanager.hsm.impl.offline.OLKeyStoreImpl;
import io.mosip.kernel.keymanager.hsm.impl.pkcs.PKCS12KeyStoreImpl;
import io.mosip.kernel.keymanager.hsm.util.AuthorityCertificateUtility;
import io.mosip.kernel.keymanagerservice.dto.AuthorityCertificateParameters;
import io.mosip.kernel.keymanagerservice.dto.AuthorityCertificateParameters.Role;

/** Exercises the authority key generation on a real PKCS12 keystore file. */
public class AuthorityKeyStoreTest {

	private File dir;
	private PKCS12KeyStoreImpl pkcs12;
	private KeyStoreImpl wrapper;

	@Before
	public void setUp() throws Exception {
		dir = Files.createTempDirectory("authority-ks").toFile();
		Map<String, String> map = new HashMap<>();
		map.put("CONFIG_FILE_PATH", new File(dir, "ks.p12").getAbsolutePath());
		map.put("PKCS11_KEYSTORE_PASSWORD", "test1234");
		map.put("SYM_KEY_ALGORITHM", "AES");
		map.put("SYM_KEY_SIZE", "256");
		map.put("ASYM_KEY_ALGORITHM", "RSA");
		map.put("ASYM_KEY_SIZE", "2048");
		map.put("ASYM_KEY_EC_ALGORITHM", "EC");
		map.put("CERT_SIGN_ALGORITHM", "SHA256withRSA");
		pkcs12 = new PKCS12KeyStoreImpl(map);
		wrapper = new KeyStoreImpl();
		ReflectionTestUtils.setField(wrapper, "keyStore", pkcs12);
	}

	@After
	public void tearDown() {
		File[] files = dir.listFiles();
		if (files != null) {
			for (File f : files) {
				f.delete();
			}
		}
		dir.delete();
	}

	@Test
	public void generatesRootAndDocumentSignersThroughWrapper() throws Exception {
		wrapper.generateAndStoreAuthorityAsymmetricKey("root", null,
				AuthorityCertificateUtilityTest.params(Role.IACA_ROOT, 365 * 5), "secp256r1");
		X509Certificate root = (X509Certificate) wrapper.getCertificate("root");
		assertNotNull(root);
		assertEquals("EC", root.getPublicKey().getAlgorithm());
		AuthorityCertificateUtility.validateAuthorityCertificate(root, null);

		String[] types = { "secp256r1", "secp256k1", "RSA", "ed25519" };
		for (String type : types) {
			String alias = "ds-" + type.toLowerCase();
			wrapper.generateAndStoreAuthorityAsymmetricKey(alias, "root",
					AuthorityCertificateUtilityTest.params(Role.DOCUMENT_SIGNER, 300), type);
			X509Certificate ds = (X509Certificate) wrapper.getCertificate(alias);
			assertNotNull(type, ds);
			AuthorityCertificateUtility.validateAuthorityCertificate(ds, root);
			assertNotNull(wrapper.getPrivateKey(alias));
		}
		assertTrue(wrapper.getAllAlias().containsAll(java.util.Arrays.asList("root", "ds-secp256r1", "ds-rsa")));
	}

	@Test
	public void documentSignerRequiresExistingIssuerAlias() throws Exception {
		try {
			wrapper.generateAndStoreAuthorityAsymmetricKey("ds", "missing-root",
					AuthorityCertificateUtilityTest.params(Role.DOCUMENT_SIGNER, 300), "secp256r1");
			fail("missing issuer alias must fail");
		} catch (RuntimeException expected) {
			assertNotNull(expected.getMessage());
		}
	}

	@Test
	public void wrapperRejectsKeystoreWithoutAuthoritySupport() throws Exception {
		KeyStoreImpl other = new KeyStoreImpl();
		ReflectionTestUtils.setField(other, "keyStore", org.mockito.Mockito.mock(io.mosip.kernel.core.keymanager.spi.ECKeyStore.class));
		try {
			other.generateAndStoreAuthorityAsymmetricKey("a", null,
					AuthorityCertificateUtilityTest.params(Role.IACA_ROOT, 10), "secp256r1");
			fail("unsupported keystore must be rejected");
		} catch (KeystoreProcessingException expected) {
			assertTrue(expected.getMessage().contains("authority"));
		}
	}

	@Test
	public void offlineKeystoreRejectsAuthorityGeneration() throws Exception {
		OLKeyStoreImpl offline = new OLKeyStoreImpl(new HashMap<>());
		try {
			offline.generateAndStoreAuthorityAsymmetricKey("a", null,
					AuthorityCertificateUtilityTest.params(Role.IACA_ROOT, 10), "secp256r1");
			fail("offline keystore must reject");
		} catch (KeystoreProcessingException expected) {
			assertNotNull(expected.getErrorCode());
		}
	}
}
