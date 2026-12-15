package io.mosip.kernel.keymanager.hsm.test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.apache.commons.lang3.tuple.ImmutablePair;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.mockito.InOrder;
import org.springframework.test.util.ReflectionTestUtils;

import io.mosip.kernel.core.keymanager.exception.KeystoreProcessingException;
import io.mosip.kernel.core.keymanager.model.CertificateParameters;
import io.mosip.kernel.core.keymanager.spi.ECKeyStore;
import io.mosip.kernel.cryptomanager.util.CryptomanagerUtils;
import io.mosip.kernel.keymanager.hsm.spi.AuthorityKeyStore;
import io.mosip.kernel.keymanager.hsm.util.AuthorityCertificateUtility;
import io.mosip.kernel.keymanagerservice.constant.KeymanagerConstant;
import io.mosip.kernel.keymanagerservice.dto.AuthorityCertificateParameters;
import io.mosip.kernel.keymanagerservice.dto.RevokeIACAKeyRequestDto;
import io.mosip.kernel.keymanagerservice.dto.RevokeIACAKeyResponseDto;
import io.mosip.kernel.keymanagerservice.dto.IACACrlResponseDto;
import io.mosip.kernel.keymanagerservice.dto.RevokeKeyRequestDto;
import io.mosip.kernel.keymanagerservice.entity.CrlStore;
import io.mosip.kernel.keymanagerservice.entity.KeyRevocation;
import io.mosip.kernel.keymanager.hsm.util.AuthorityCrlUtility;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateResponseDto;
import io.mosip.kernel.keymanagerservice.entity.KeyAlias;
import io.mosip.kernel.keymanagerservice.exception.KeymanagerServiceException;
import io.mosip.kernel.keymanagerservice.exception.NoUniqueAliasException;
import io.mosip.kernel.keymanagerservice.helper.KeymanagerDBHelper;
import io.mosip.kernel.keymanagerservice.service.impl.KeymanagerServiceImpl;
import io.mosip.kernel.keymanagerservice.util.KeymanagerUtil;

/** Unit tests of the IACA / Document Signer key generation in KeymanagerServiceImpl. */
public class KeymanagerServiceIACATest {

	private static final String ROOT = "IACA_ROOT";
	private static final String DS = "CERTIFY_ISO_MDL";

	private KeymanagerServiceImpl service;
	private KeymanagerDBHelper dbHelper;
	private ECKeyStore keyStore;
	private final Map<String, java.security.KeyPair> keys = new HashMap<>();
	private final Map<String, X509Certificate> certs = new HashMap<>();
	private final Map<String, List<KeyAlias>> allAliases = new HashMap<>();
	private final Map<String, List<KeyAlias>> currentAliases = new HashMap<>();
	private final List<String> generationOrder = new ArrayList<>();

	@BeforeClass
	public static void registerProvider() {
		if (Security.getProvider("BC") == null) {
			Security.addProvider(new BouncyCastleProvider());
		}
	}

	@Before
	public void setUp() throws Exception {
		service = new KeymanagerServiceImpl();
		dbHelper = mock(KeymanagerDBHelper.class);
		keyStore = mock(ECKeyStore.class, withSettings().extraInterfaces(AuthorityKeyStore.class));
		KeymanagerUtil keymanagerUtil = mock(KeymanagerUtil.class);
		CryptomanagerUtils cryptomanagerUtil = mock(CryptomanagerUtils.class);

		when(keymanagerUtil.isValidResponseType(anyString())).thenAnswer(i -> {
			String t = i.getArgument(0);
			return t != null && !t.trim().isEmpty();
		});
		when(keymanagerUtil.getUniqueIdentifier(anyString())).thenAnswer(i -> "UID-" + i.getArgument(0));
		when(keymanagerUtil.getPEMFormatedData(any())).thenReturn("PEM");
		when(keymanagerUtil.getCertificateParameters(any(KeyPairGenerateRequestDto.class), any(LocalDateTime.class),
				any(LocalDateTime.class), anyString())).thenAnswer(i -> {
					KeyPairGenerateRequestDto r = i.getArgument(0);
					CertificateParameters p = new CertificateParameters();
					p.setCommonName(r.getCommonName() == null ? "www.mosip.io (" + i.getArgument(3) + ")"
							: r.getCommonName());
					p.setOrganization(r.getOrganization() == null ? "IITB" : r.getOrganization());
					p.setLocation(r.getLocation() == null ? "BANGALORE" : r.getLocation());
					p.setState("KA");
					p.setCountry("IN");
					p.setNotBefore(i.getArgument(1));
					p.setNotAfter(i.getArgument(2));
					return p;
				});
		when(cryptomanagerUtil.getCertificateThumbprintInHex(any(X509Certificate.class))).thenReturn("THUMB");

		when(dbHelper.getKeyAliases(anyString(), anyString(), any(LocalDateTime.class))).thenAnswer(i -> {
			String app = i.getArgument(0);
			Map<String, List<KeyAlias>> m = new HashMap<>();
			String key = k(app, i.getArgument(1));
			m.put(KeymanagerConstant.KEYALIAS, allAliases.computeIfAbsent(key, x -> new ArrayList<>()));
			m.put(KeymanagerConstant.CURRENTKEYALIAS, currentAliases.computeIfAbsent(key, x -> new ArrayList<>()));
			return m;
		});
		when(dbHelper.getExpiryPolicy(anyString(), any(LocalDateTime.class), anyList())).thenAnswer(i -> {
			LocalDateTime ts = i.getArgument(1);
			return ROOT.equals(i.getArgument(0)) ? ts.plusDays(2920) : ts.plusDays(457);
		});

		// Fake keystore: builds the real authority certificate in memory.
		doAnswer(i -> {
			String alias = i.getArgument(0);
			String signAlias = i.getArgument(1);
			AuthorityCertificateParameters params = i.getArgument(2);
			String type = i.getArgument(3);
			java.security.KeyPair kp;
			if ("RSA".equals(type)) {
				java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("RSA", "BC");
				g.initialize(2048);
				kp = g.generateKeyPair();
			} else {
				kp = AuthorityCertificateUtilityTest.ec(type);
			}
			X509Certificate signer = signAlias == null ? null : certs.get(signAlias);
			java.security.PrivateKey signKey = signAlias == null ? kp.getPrivate() : keys.get(signAlias).getPrivate();
			certs.put(alias, AuthorityCertificateUtility.generateAuthorityX509Certificate(signKey, signer,
					kp.getPublic(), params, "BC"));
			keys.put(alias, kp);
			generationOrder.add(params.getRole() + ":" + alias);
			return null;
		}).when((AuthorityKeyStore) keyStore).generateAndStoreAuthorityAsymmetricKey(anyString(), any(),
				any(AuthorityCertificateParameters.class), anyString());
		when(keyStore.getCertificate(anyString())).thenAnswer(i -> certs.get(i.getArgument(0)));

		when(keyStore.getAsymmetricKey(anyString())).thenAnswer(i -> {
			String a = i.getArgument(0);
			return keys.containsKey(a) ? new java.security.KeyStore.PrivateKeyEntry(keys.get(a).getPrivate(),
					new java.security.cert.Certificate[] { certs.get(a) }) : null;
		});
		when(keyStore.getKeystoreProviderName()).thenReturn("BC");
		ReflectionTestUtils.setField(service, "iacaCrlValidityDays", 7);
		ReflectionTestUtils.setField(service, "iacaCrlRefreshBeforeHours", 24);
		ReflectionTestUtils.setField(service, "dbHelper", dbHelper);
		ReflectionTestUtils.setField(service, "keyStore", keyStore);
		ReflectionTestUtils.setField(service, "keymanagerUtil", keymanagerUtil);
		ReflectionTestUtils.setField(service, "cryptomanagerUtil", cryptomanagerUtil);
		ReflectionTestUtils.setField(service, "eccCurve", "SECP256R1");
		ReflectionTestUtils.setField(service, "iacaRootCommonName", "Test IACA Root");
		ReflectionTestUtils.setField(service, "iacaDsCommonName", "Test DS");
		ReflectionTestUtils.setField(service, "iacaRootCountry", "in");
		ReflectionTestUtils.setField(service, "iacaRootState", "KA");
		ReflectionTestUtils.setField(service, "iacaIssuerAltNameEmail", "iaca@example.org");
		ReflectionTestUtils.setField(service, "iacaIssuerAltNameUri", "https://iaca.example.org");
		ReflectionTestUtils.setField(service, "iacaCrlDistributionUrl", "https://iaca.example.org/crl.crl");
		ReflectionTestUtils.setField(service, "ed25519SupportFlag", true);
	}

	private static KeyPairGenerateRequestDto request(String app, String ref, Boolean force) {
		KeyPairGenerateRequestDto r = new KeyPairGenerateRequestDto();
		r.setApplicationId(app);
		r.setReferenceId(ref);
		r.setForce(force);
		return r;
	}

	private static String k(String app, String ref) {
		return app + "|" + ref;
	}

	private KeyAlias keyAlias(String alias, String app, LocalDateTime from, LocalDateTime to) {
		KeyAlias k = new KeyAlias();
		k.setAlias(alias);
		k.setApplicationId(app);
		k.setReferenceId("");
		k.setKeyGenerationTime(from);
		k.setKeyExpiryTime(to);
		k.setCertThumbprint("THUMB");
		k.setUniqueIdentifier("UID");
		return k;
	}

	/** Makes the in-memory IACA root look like a stored, current key. */
	private String generateRootCurrent() {
		KeyPairGenerateResponseDto root = service.generateIACAKey("CERTIFICATE", request(ROOT, "", false));
		assertNotNull(root.getCertificate());
		String alias = generationOrder.get(generationOrder.size() - 1).split(":")[1];
		KeyAlias ka = keyAlias(alias, ROOT, LocalDateTime.now().minusMinutes(5), LocalDateTime.now().plusDays(2000));
		allAliases.get(k(ROOT, "")).add(ka);
		currentAliases.get(k(ROOT, "")).add(ka);
		generationOrder.clear();
		return alias;
	}

	private void expectError(String code, Runnable r) {
		try {
			r.run();
			fail("expected error " + code);
		} catch (KeymanagerServiceException e) {
			assertEquals(code, e.getErrorCode());
		}
	}

	@Test
	public void rejectsPairsThatAreNotAllowed() {
		expectError("KER-KMS-010", () -> service.generateIACAKey("CERTIFICATE", request("ROOT", "", false)));
		expectError("KER-KMS-010", () -> service.generateIACAKey("CERTIFICATE", request(ROOT, "EC_SECP256R1_SIGN", false)));
		expectError("KER-KMS-010", () -> service.generateIACAKey("CERTIFICATE", request(DS, "X25519_ENC_KEY", false)));
		expectError("KER-KMS-005", () -> service.generateIACAKey(" ", request(ROOT, "", false)));
		verify((AuthorityKeyStore) keyStore, never()).generateAndStoreAuthorityAsymmetricKey(any(), any(), any(), any());
	}

	@Test
	public void generatesSelfSignedRoot() {
		KeyPairGenerateResponseDto response = service.generateIACAKey("CERTIFICATE", request(ROOT, null, null));
		assertEquals("PEM", response.getCertificate());
		assertEquals(1, generationOrder.size());
		X509Certificate cert = certs.values().iterator().next();
		assertArrayEquals(cert.getIssuerX500Principal().getEncoded(), cert.getSubjectX500Principal().getEncoded());
		assertTrue(cert.getSubjectX500Principal().getName().contains("C=IN"));
		verify(dbHelper).storeKeyInAlias(eq(ROOT), any(LocalDateTime.class), eq(""), anyString(),
				any(LocalDateTime.class), eq("THUMB"), anyString());
	}

	@Test
	public void documentSignerBeforeRootIsRejected() {
		expectError("KER-KMS-012", () -> service.generateIACAKey("CERTIFICATE", request(DS, "", false)));
		assertTrue(certs.isEmpty());
	}

	@Test
	public void documentSignerIsSignedByCurrentRoot() {
		String rootAlias = generateRootCurrent();
		for (String ref : new String[] { "", "EC_SECP256R1_SIGN", "EC_SECP256K1_SIGN", "RSA_2048_SIGN", "ED25519_SIGN" }) {
			if ("ED25519_SIGN".equals(ref)) {
				continue; // Ed25519 key generation is covered with the PKCS12 keystore test
			}
			certs.keySet().removeIf(a -> !a.equals(rootAlias));
			service.generateIACAKey("CERTIFICATE", request(DS, ref, false));
			X509Certificate ds = certs.entrySet().stream().filter(e -> !e.getKey().equals(rootAlias))
					.map(Map.Entry::getValue).findFirst().get();
			assertArrayEquals(ref, certs.get(rootAlias).getSubjectX500Principal().getEncoded(),
					ds.getIssuerX500Principal().getEncoded());
		}
	}

	@Test
	public void expiredRootIsRegeneratedBeforeDocumentSigner() {
		String oldRoot = generateRootCurrent();
		currentAliases.get(k(ROOT, "")).clear(); // root expired: aliases exist but none is current
		service.generateIACAKey("CERTIFICATE", request(DS, "", false));
		assertEquals(2, generationOrder.size());
		assertTrue(generationOrder.get(0).startsWith("IACA_ROOT:"));
		assertTrue(generationOrder.get(1).startsWith("DOCUMENT_SIGNER:"));
		String newRoot = generationOrder.get(0).split(":")[1];
		assertTrue(!newRoot.equals(oldRoot));
		// the regenerated root keeps the subject name of the previous root
		assertArrayEquals(certs.get(oldRoot).getSubjectX500Principal().getEncoded(),
				certs.get(newRoot).getSubjectX500Principal().getEncoded());
		X509Certificate ds = certs.get(generationOrder.get(1).split(":")[1]);
		assertArrayEquals(certs.get(newRoot).getSubjectX500Principal().getEncoded(), ds.getIssuerX500Principal().getEncoded());
		InOrder order = inOrder(dbHelper);
		order.verify(dbHelper).storeKeyInAlias(eq(ROOT), any(), anyString(), anyString(), any(), anyString(), anyString());
		order.verify(dbHelper).storeKeyInAlias(eq(DS), any(), anyString(), anyString(), any(), anyString(), anyString());
	}

	@Test
	public void existingCurrentKeyIsReturnedWithoutGeneration() {
		String rootAlias = generateRootCurrent();
		org.mockito.Mockito.clearInvocations(keyStore);
		when(dbHelper.getKeyStoreFromDB(anyString())).thenReturn(java.util.Optional.empty());
		try {
			service.generateIACAKey("CERTIFICATE", request(ROOT, "", false));
		} catch (RuntimeException ignored) {
			// certificate fetch of an existing key goes through the DB key store path; generation must not happen
		}
		verify((AuthorityKeyStore) keyStore, never()).generateAndStoreAuthorityAsymmetricKey(any(), any(), any(), any());
		assertNotNull(rootAlias);
	}

	@Test
	public void moreThanOneCurrentRootIsRejected() {
		generateRootCurrent();
		currentAliases.get(k(ROOT, "")).add(keyAlias("dup", ROOT, LocalDateTime.now(), LocalDateTime.now().plusDays(10)));
		try {
			service.generateIACAKey("CERTIFICATE", request(ROOT, "", false));
			fail();
		} catch (NoUniqueAliasException expected) {
			assertNotNull(expected.getErrorCode());
		}
		try {
			service.generateIACAKey("CERTIFICATE", request(DS, "", false));
			fail();
		} catch (NoUniqueAliasException expected) {
			assertNotNull(expected.getErrorCode());
		}
	}

	@Test
	public void forceExpiresCurrentRootAndGeneratesNewOne() {
		String old = generateRootCurrent();
		service.generateIACAKey("CERTIFICATE", request(ROOT, "", true));
		verify(dbHelper).storeKeyInAlias(eq(ROOT), any(), eq(""), eq(old),
				org.mockito.ArgumentMatchers.argThat((LocalDateTime t) -> t.isBefore(LocalDateTime.now().plusDays(1))), anyString(), anyString());
		assertEquals(1, generationOrder.size());
	}

	@Test
	public void missingConfigurationIsRejected() {
		ReflectionTestUtils.setField(service, "iacaCrlDistributionUrl", " ");
		expectError("KER-KMS-005", () -> service.generateIACAKey("CERTIFICATE", request(ROOT, "", false)));
		ReflectionTestUtils.setField(service, "iacaCrlDistributionUrl", "https://x/crl");
		ReflectionTestUtils.setField(service, "iacaIssuerAltNameEmail", "");
		ReflectionTestUtils.setField(service, "iacaIssuerAltNameUri", null);
		expectError("KER-KMS-005", () -> service.generateIACAKey("CERTIFICATE", request(ROOT, "", false)));
	}

	@Test
	public void unsupportedCurveForEmptyRefIsRejected() {
		ReflectionTestUtils.setField(service, "eccCurve", "ED25519");
		expectError("KER-KMS-005", () -> service.generateIACAKey("CERTIFICATE", request(ROOT, "", false)));
	}

	private static String cn(X509Certificate c) {
		return org.bouncycastle.asn1.x500.X500Name.getInstance(c.getSubjectX500Principal().getEncoded())
				.getRDNs(org.bouncycastle.asn1.x500.style.BCStyle.CN)[0].getFirst().getValue().toString();
	}

	@Test
	public void commonNameHasNoAppIdSuffixAndRequestWinsOverProperty() {
		generateRootCurrent();
		assertEquals("Test IACA Root", cn(certs.values().iterator().next()));
		KeyPairGenerateRequestDto r = request(DS, "", false);
		r.setCommonName("Request DS");
		service.generateIACAKey("CERTIFICATE", r);
		service.generateIACAKey("CERTIFICATE", request(DS, "RSA_2048_SIGN", false));
		List<String> names = new ArrayList<>();
		certs.values().forEach(c -> names.add(cn(c)));
		assertTrue(names.toString(), names.contains("Request DS"));
		assertTrue(names.toString(), names.contains("Test DS"));
		names.forEach(n -> assertTrue(n, !n.contains("(")));
	}

	@Test
	public void commonNameMissingEverywhereIsRejected() {
		ReflectionTestUtils.setField(service, "iacaRootCommonName", " ");
		expectError("KER-KMS-005", () -> service.generateIACAKey("CERTIFICATE", request(ROOT, "", false)));
		generateRootWithName();
		ReflectionTestUtils.setField(service, "iacaDsCommonName", null);
		expectError("KER-KMS-005", () -> service.generateIACAKey("CERTIFICATE", request(DS, "", false)));
	}

	private void generateRootWithName() {
		KeyPairGenerateRequestDto r = request(ROOT, "", false);
		r.setCommonName("Explicit Root");
		service.generateIACAKey("CERTIFICATE", r);
		String alias = generationOrder.get(generationOrder.size() - 1).split(":")[1];
		KeyAlias ka = keyAlias(alias, ROOT, LocalDateTime.now().minusMinutes(5), LocalDateTime.now().plusDays(2000));
		allAliases.get(k(ROOT, "")).add(ka);
		currentAliases.get(k(ROOT, "")).add(ka);
	}

	@Test
	public void ed25519DocumentSignerIsWrappedInDbWhenHsmHasNoEd25519Support() throws Exception {
		String root = generateRootCurrent();
		ReflectionTestUtils.setField(service, "ed25519SupportFlag", false);
		// wrapping (master) key: the empty reference DS key
		service.generateIACAKey("CERTIFICATE", request(DS, "", false));
		String masterAlias = certs.keySet().stream().filter(a -> !a.equals(root)).findFirst().get();
		KeyAlias master = keyAlias(masterAlias, DS, LocalDateTime.now().minusMinutes(1), LocalDateTime.now().plusDays(300));
		allAliases.computeIfAbsent(k(DS, ""), x -> new ArrayList<>()).add(master);
		currentAliases.computeIfAbsent(k(DS, ""), x -> new ArrayList<>()).add(master);
		// Ed25519 reference has its own alias lists
		io.mosip.kernel.keygenerator.bouncycastle.KeyGenerator keyGenerator = mock(
				io.mosip.kernel.keygenerator.bouncycastle.KeyGenerator.class);
		java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("Ed25519");
		java.security.KeyPair edKeys = g.generateKeyPair();
		when(keyGenerator.getEd25519KeyPair()).thenReturn(edKeys);
		ReflectionTestUtils.setField(service, "keyGenerator", keyGenerator);
		KeymanagerUtil util = (KeymanagerUtil) ReflectionTestUtils.getField(service, "keymanagerUtil");
		when(util.encryptKey(any(java.security.PrivateKey.class), any(java.security.PublicKey.class)))
				.thenReturn(new byte[] { 1, 2, 3 });
		when(keyStore.getAsymmetricKey(root)).thenReturn(new java.security.KeyStore.PrivateKeyEntry(
				keys.get(root).getPrivate(), new java.security.cert.Certificate[] { certs.get(root) }));
		when(keyStore.getKeystoreProviderName()).thenReturn("BC");
		when(dbHelper.getKeyAliases(eq(DS), eq("ED25519_SIGN"), any(LocalDateTime.class))).thenAnswer(i -> {
			Map<String, List<KeyAlias>> m = new HashMap<>();
			m.put(KeymanagerConstant.KEYALIAS, new ArrayList<>());
			m.put(KeymanagerConstant.CURRENTKEYALIAS, new ArrayList<>());
			return m;
		});
		when(dbHelper.getKeyAliases(eq(DS), eq(""), any(LocalDateTime.class))).thenAnswer(i -> {
			Map<String, List<KeyAlias>> m = new HashMap<>();
			m.put(KeymanagerConstant.KEYALIAS, allAliases.get(k(DS, "")));
			m.put(KeymanagerConstant.CURRENTKEYALIAS, currentAliases.get(k(DS, "")));
			return m;
		});
		generationOrder.clear();

		KeyPairGenerateResponseDto response = service.generateIACAKey("CERTIFICATE", request(DS, "ED25519_SIGN", false));
		assertEquals("PEM", response.getCertificate());
		// not generated in the keystore, but stored wrapped in the DB key store
		assertTrue(generationOrder.isEmpty());
		verify(dbHelper).storeKeyInDBStore(anyString(), eq(masterAlias), anyString(), anyString());
		verify(dbHelper).storeKeyInAlias(eq(DS), any(LocalDateTime.class), eq("ED25519_SIGN"), anyString(),
				any(LocalDateTime.class), eq("THUMB"), anyString());
	}

	@Test
	public void ed25519RotationHookKeepsPrivateKeyAndAuthorityProfile() throws Exception {
		String root = generateRootCurrent();
		ReflectionTestUtils.setField(service, "ed25519SupportFlag", false);
		service.generateIACAKey("CERTIFICATE", request(DS, "", false));
		String masterAlias = certs.keySet().stream().filter(a -> !a.equals(root)).findFirst().get();
		KeyAlias master = keyAlias(masterAlias, DS, LocalDateTime.now().minusMinutes(1), LocalDateTime.now().plusDays(300));
		allAliases.computeIfAbsent(k(DS, ""), x -> new ArrayList<>()).add(master);
		currentAliases.computeIfAbsent(k(DS, ""), x -> new ArrayList<>()).add(master);
		io.mosip.kernel.keygenerator.bouncycastle.KeyGenerator keyGenerator = mock(
				io.mosip.kernel.keygenerator.bouncycastle.KeyGenerator.class);
		java.security.KeyPair edKeys = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
		when(keyGenerator.getEd25519KeyPair()).thenReturn(edKeys);
		ReflectionTestUtils.setField(service, "keyGenerator", keyGenerator);
		KeymanagerUtil util = (KeymanagerUtil) ReflectionTestUtils.getField(service, "keymanagerUtil");
		when(util.encryptKey(any(java.security.PrivateKey.class), any(java.security.PublicKey.class)))
				.thenReturn(new byte[] { 9 });
		when(keyStore.getAsymmetricKey(root)).thenReturn(new java.security.KeyStore.PrivateKeyEntry(
				keys.get(root).getPrivate(), new java.security.cert.Certificate[] { certs.get(root) }));
		when(keyStore.getKeystoreProviderName()).thenReturn("BC");
		when(dbHelper.getKeyAliases(eq(DS), eq(""), any(LocalDateTime.class))).thenAnswer(i -> {
			Map<String, List<KeyAlias>> m = new HashMap<>();
			m.put(KeymanagerConstant.KEYALIAS, allAliases.get(k(DS, "")));
			m.put(KeymanagerConstant.CURRENTKEYALIAS, currentAliases.get(k(DS, "")));
			return m;
		});
		Object[] details = service.generateEd25519KeyPairDetails(DS, "ED25519_SIGN", LocalDateTime.now(),
				new ArrayList<>(allAliases.get(k(DS, ""))));
		assertEquals(edKeys.getPrivate(), details[0]);
		X509Certificate ds = (X509Certificate) details[1];
		assertArrayEquals(certs.get(root).getSubjectX500Principal().getEncoded(), ds.getIssuerX500Principal().getEncoded());
		assertTrue(ds.getExtendedKeyUsage().contains("1.0.18013.5.1.2"));
		assertNotNull(details[2]);
	}

	@Test
	public void keystoreWithoutAuthoritySupportIsRejected() {
		ReflectionTestUtils.setField(service, "keyStore", mock(ECKeyStore.class));
		try {
			service.generateIACAKey("CERTIFICATE", request(ROOT, "", false));
			fail();
		} catch (KeystoreProcessingException expected) {
			assertNotNull(expected.getErrorCode());
		}
	}

	@Test
	public void rotationHookRegeneratesRootWithPreviousSubject() {
		String old = generateRootCurrent();
		List<KeyAlias> existing = allAliases.get(k(ROOT, ""));
		ImmutablePair<String, X509Certificate> pair = ReflectionTestUtils.invokeMethod(service,
				"generateKeyPairInHSM", "new-alias", ROOT, "", LocalDateTime.now(), existing);
		assertNotNull(pair.getLeft());
		assertArrayEquals(certs.get(old).getSubjectX500Principal().getEncoded(),
				pair.getRight().getSubjectX500Principal().getEncoded());
		assertEquals(pair.getRight(), certs.get("new-alias"));
	}

	@Test
	public void rotationHookRegeneratesDocumentSignerUnderCurrentRoot() {
		String root = generateRootCurrent();
		service.generateIACAKey("CERTIFICATE", request(DS, "RSA_2048_SIGN", false));
		String firstAlias = certs.keySet().stream().filter(a -> !a.equals(root)).findFirst().get();
		KeyAlias previous = keyAlias(firstAlias, DS, LocalDateTime.now().minusDays(500), LocalDateTime.now().minusDays(1));
		previous.setReferenceId("RSA_2048_SIGN");
		List<KeyAlias> list = new ArrayList<>();
		list.add(previous);
		ImmutablePair<String, X509Certificate> pair = ReflectionTestUtils.invokeMethod(service,
				"generateKeyPairInHSM", "ds-new", DS, "RSA_2048_SIGN", LocalDateTime.now(), list);
		assertArrayEquals(certs.get(root).getSubjectX500Principal().getEncoded(),
				pair.getRight().getIssuerX500Principal().getEncoded());
		assertEquals("RSA", pair.getRight().getPublicKey().getAlgorithm());
	}

	@Test
	public void certificateLookupOfAuthorityKeysUsesTheHsmPath() {
		String root = generateRootCurrent();
		// getCertificateFromDBStore must route authority keys to the HSM lookup (current key present)
		CertificateInfoHolder holder = new CertificateInfoHolder();
		holder.info = ReflectionTestUtils.invokeMethod(service, "getCertificateFromDBStore", ROOT,
				LocalDateTime.now(), "", true);
		assertNotNull(holder.info);
		assertEquals(root, ReflectionTestUtils.invokeMethod(holder.info, "getAlias"));
	}

	private static class CertificateInfoHolder {
		Object info;
	}

	// ---------------------------------------------------------------- phase 2: revocation

	private static RevokeIACAKeyRequestDto revoke(String app, String ref, Boolean autoGen, String reason) {
		return new RevokeIACAKeyRequestDto(app, ref, autoGen, reason);
	}

	/** Generates a Document Signer key and registers it as the current key of its pair. */
	private String dsCurrent(String ref) {
		service.generateIACAKey("CERTIFICATE", request(DS, ref, false));
		String alias = generationOrder.get(generationOrder.size() - 1).split(":")[1];
		KeyAlias ka = keyAlias(alias, DS, LocalDateTime.now().minusMinutes(1), LocalDateTime.now().plusDays(300));
		ka.setReferenceId(ref);
		allAliases.computeIfAbsent(k(DS, ref), x -> new ArrayList<>()).add(ka);
		currentAliases.computeIfAbsent(k(DS, ref), x -> new ArrayList<>()).add(ka);
		return alias;
	}

	private static String serialHex(X509Certificate c) {
		return c.getSerialNumber().toString(16).toUpperCase();
	}

	@Test
	public void revokeRejectsPairsAndReasonsThatAreNotAllowed() {
		expectError("KER-KMS-010", () -> service.revokeIACAKey(revoke("ROOT", "", false, null)));
		expectError("KER-KMS-010", () -> service.revokeIACAKey(revoke(ROOT, "RSA_2048_SIGN", false, null)));
		generateRootCurrent();
		expectError("KER-KMS-005", () -> service.revokeIACAKey(revoke(ROOT, "", false, "BECAUSE")));
		expectError("KER-KMS-005", () -> service.revokeIACAKey(revoke(ROOT, "", false, "REMOVE_FROM_CRL")));
	}

	@Test
	public void revokeWithoutCurrentKeyIsRejected() {
		try {
			service.revokeIACAKey(revoke(DS, "RSA_2048_SIGN", false, null));
			fail();
		} catch (NoUniqueAliasException expected) {
			assertNotNull(expected.getErrorCode());
		}
		verify(dbHelper, never()).storeRevokedKey(any(), any(), any(), any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyInt());
	}

	@Test
	public void revokingDocumentSignerRecordsDefaultReasonAndKeepsRootCurrent() {
		String root = generateRootCurrent();
		String ds = dsCurrent("EC_SECP256R1_SIGN");
		RevokeIACAKeyResponseDto response = service.revokeIACAKey(revoke(DS, "EC_SECP256R1_SIGN", null, null));
		assertEquals("Key Revoked", response.getStatus());
		assertEquals(serialHex(certs.get(ds)), response.getRevokedCertificateSerialNumber());
		assertEquals(null, response.getCertificate());
		verify(dbHelper).storeRevokedKey(eq(ds), eq(DS), eq("EC_SECP256R1_SIGN"), eq(serialHex(certs.get(ds))),
				eq("THUMB"), eq(AuthorityCrlUtility.getSubjectKeyIdHex(certs.get(root))), any(LocalDateTime.class), eq(0));
		verify(dbHelper).storeKeyInAlias(eq(DS), any(), eq("EC_SECP256R1_SIGN"), eq(ds),
				org.mockito.ArgumentMatchers.argThat((LocalDateTime t) -> t.isBefore(LocalDateTime.now().plusDays(1))),
				anyString(), anyString());
		assertEquals(1, generationOrder.size()); // only the DS generated for the setup
	}

	@Test
	public void revokeUsesTheRequestedReasonAndGeneratesNewKeyOnRequest() {
		generateRootCurrent();
		String ds = dsCurrent("RSA_2048_SIGN");
		generationOrder.clear();
		RevokeIACAKeyResponseDto response = service.revokeIACAKey(revoke(DS, "RSA_2048_SIGN", true, "key_compromise"));
		verify(dbHelper).storeRevokedKey(eq(ds), eq(DS), eq("RSA_2048_SIGN"), anyString(), anyString(), anyString(),
				any(LocalDateTime.class), eq(1));
		assertEquals("PEM", response.getCertificate());
		assertEquals(1, generationOrder.size());
		assertTrue(generationOrder.get(0).startsWith("DOCUMENT_SIGNER:"));
	}

	@Test
	public void revokingRootRevokesOnlyDocumentSignersThatChainToIt() throws Exception {
		String root = generateRootCurrent();
		String dsEmpty = dsCurrent("");
		String dsRsa = dsCurrent("RSA_2048_SIGN");
		// a current DS signed by another IACA root must not be touched
		java.security.KeyPair otherRootKeys = AuthorityCertificateUtilityTest.ec("secp256r1");
		X509Certificate otherRoot = AuthorityCertificateUtility.generateAuthorityX509Certificate(
				otherRootKeys.getPrivate(), null, otherRootKeys.getPublic(),
				AuthorityCertificateUtilityTest.params(AuthorityCertificateParameters.Role.IACA_ROOT, 300), "BC");
		java.security.KeyPair foreignKeys = AuthorityCertificateUtilityTest.ec("secp256k1");
		certs.put("foreign", AuthorityCertificateUtility.generateAuthorityX509Certificate(otherRootKeys.getPrivate(),
				otherRoot, foreignKeys.getPublic(),
				AuthorityCertificateUtilityTest.params(AuthorityCertificateParameters.Role.DOCUMENT_SIGNER, 300), "BC"));
		KeyAlias foreign = keyAlias("foreign", DS, LocalDateTime.now().minusMinutes(1), LocalDateTime.now().plusDays(300));
		foreign.setReferenceId("EC_SECP256K1_SIGN");
		allAliases.computeIfAbsent(k(DS, "EC_SECP256K1_SIGN"), x -> new ArrayList<>()).add(foreign);
		currentAliases.computeIfAbsent(k(DS, "EC_SECP256K1_SIGN"), x -> new ArrayList<>()).add(foreign);
		generationOrder.clear();

		RevokeIACAKeyResponseDto response = service.revokeIACAKey(revoke(ROOT, "", false, "CA_COMPROMISE"));
		assertEquals(serialHex(certs.get(root)), response.getRevokedCertificateSerialNumber());
		verify(dbHelper).storeRevokedKey(eq(root), eq(ROOT), eq(""), anyString(), anyString(), anyString(),
				any(LocalDateTime.class), eq(2));
		verify(dbHelper).storeRevokedKey(eq(dsEmpty), eq(DS), eq(""), anyString(), anyString(), anyString(),
				any(LocalDateTime.class), eq(2));
		verify(dbHelper).storeRevokedKey(eq(dsRsa), eq(DS), eq("RSA_2048_SIGN"), anyString(), anyString(), anyString(),
				any(LocalDateTime.class), eq(2));
		verify(dbHelper, never()).storeRevokedKey(eq("foreign"), any(), any(), any(), any(), any(), any(),
				org.mockito.ArgumentMatchers.anyInt());
		assertTrue(generationOrder.isEmpty());
	}

	@Test
	public void revokingRootCanGenerateANewRoot() {
		String old = generateRootCurrent();
		RevokeIACAKeyResponseDto response = service.revokeIACAKey(revoke(ROOT, "", true, null));
		assertEquals("PEM", response.getCertificate());
		assertEquals(1, generationOrder.size());
		assertTrue(generationOrder.get(0).startsWith("IACA_ROOT:"));
		assertTrue(!generationOrder.get(0).endsWith(old));
	}

	@Test
	public void forceOnDocumentSignerIsRecordedAsSupersededButNotForTheRoot() {
		generateRootCurrent();
		String ds = dsCurrent("EC_SECP256R1_SIGN");
		service.generateIACAKey("CERTIFICATE", request(DS, "EC_SECP256R1_SIGN", true));
		verify(dbHelper).storeRevokedKey(eq(ds), eq(DS), eq("EC_SECP256R1_SIGN"), anyString(), anyString(), anyString(),
				any(LocalDateTime.class), eq(4));
		service.generateIACAKey("CERTIFICATE", request(ROOT, "", true));
		verify(dbHelper, never()).storeRevokedKey(any(), eq(ROOT), any(), any(), any(), any(), any(),
				org.mockito.ArgumentMatchers.anyInt());
	}

	@Test
	public void legacyRevokeKeyRejectsAuthorityPairs() {
		expectError("KER-KMS-021", () -> service.revokeKey(new RevokeKeyRequestDto(DS, "EC_SECP256R1_SIGN", null)));
		expectError("KER-KMS-021", () -> service.revokeKey(new RevokeKeyRequestDto(ROOT, "", null)));
	}

	// ---------------------------------------------------------------- phase 2: CRL

	private static java.security.cert.X509CRL parse(String crlData) throws Exception {
		return (java.security.cert.X509CRL) java.security.cert.CertificateFactory.getInstance("X.509")
				.generateCRL(new java.io.ByteArrayInputStream(io.mosip.kernel.core.util.CryptoUtil.decodeURLSafeBase64(crlData)));
	}

	private KeyRevocation revocation(String alias, X509Certificate cert, int reason) {
		KeyRevocation r = new KeyRevocation();
		r.setAlias(alias);
		r.setApplicationId(DS);
		r.setCertSerial(serialHex(cert));
		r.setRevocationTime(LocalDateTime.now(java.time.ZoneOffset.UTC).minusHours(1));
		r.setReasonCode(reason);
		return r;
	}

	@Test
	public void crlNeedsAnActiveRoot() {
		expectError("KER-KMS-012", () -> service.getIACACrl());
		String root = generateRootCurrent();
		currentAliases.get(k(ROOT, "")).clear();
		try {
			service.getIACACrl();
			fail();
		} catch (NoUniqueAliasException expected) {
			assertNotNull(expected.getErrorCode());
		}
		assertNotNull(root);
	}

	@Test
	public void crlIsSignedByTheActiveRootAndListsRevokedKeys() throws Exception {
		String root = generateRootCurrent();
		String ds = dsCurrent("EC_SECP256R1_SIGN");
		String other = dsCurrent("RSA_2048_SIGN");
		String rootKeyId = AuthorityCrlUtility.getSubjectKeyIdHex(certs.get(root));
		when(dbHelper.getRevokedKeys(rootKeyId)).thenReturn(java.util.Arrays.asList(revocation(ds, certs.get(ds), 1)));

		IACACrlResponseDto response = service.getIACACrl();
		assertEquals(Long.valueOf(1), response.getCrlNumber());
		assertTrue(response.getNextUpdate().isAfter(response.getThisUpdate().plusDays(6)));
		java.security.cert.X509CRL crl = parse(response.getCrl());
		crl.verify(certs.get(root).getPublicKey());
		assertArrayEquals(certs.get(root).getSubjectX500Principal().getEncoded(), crl.getIssuerX500Principal().getEncoded());
		assertTrue(crl.isRevoked(certs.get(ds)));
		assertTrue(!crl.isRevoked(certs.get(other)));
		assertEquals(java.security.cert.CRLReason.KEY_COMPROMISE,
				crl.getRevokedCertificate(certs.get(ds)).getRevocationReason());
		verify(dbHelper).storeCrl(eq(root), eq(rootKeyId), eq(1L), any(LocalDateTime.class), any(LocalDateTime.class),
				eq(response.getCrl()));
	}

	private CrlStore stored(String root, long number, LocalDateTime thisUpdate, LocalDateTime nextUpdate) {
		CrlStore c = new CrlStore();
		c.setIssuerAlias(root);
		c.setIssuerKeyId(AuthorityCrlUtility.getSubjectKeyIdHex(certs.get(root)));
		c.setCrlNumber(number);
		c.setThisUpdate(thisUpdate);
		c.setNextUpdate(nextUpdate);
		c.setCrlData("STORED");
		return c;
	}

	@Test
	public void freshStoredCrlIsReturnedWithoutReissue() {
		String root = generateRootCurrent();
		String keyId = AuthorityCrlUtility.getSubjectKeyIdHex(certs.get(root));
		LocalDateTime now = LocalDateTime.now(java.time.ZoneOffset.UTC);
		when(dbHelper.getLatestCrl(keyId)).thenReturn(stored(root, 4, now.minusDays(1), now.plusDays(6)));
		when(dbHelper.getLatestRevocationTime(keyId)).thenReturn(now.minusDays(2));
		IACACrlResponseDto response = service.getIACACrl();
		assertEquals("STORED", response.getCrl());
		assertEquals(Long.valueOf(4), response.getCrlNumber());
		verify(dbHelper, never()).storeCrl(any(), any(), org.mockito.ArgumentMatchers.anyLong(), any(), any(), any());
	}

	@Test
	public void crlIsReissuedAfterANewRevocationOrInsideTheRefreshWindow() {
		String root = generateRootCurrent();
		String keyId = AuthorityCrlUtility.getSubjectKeyIdHex(certs.get(root));
		LocalDateTime now = LocalDateTime.now(java.time.ZoneOffset.UTC);
		// a revocation newer than the stored CRL
		when(dbHelper.getLatestCrl(keyId)).thenReturn(stored(root, 4, now.minusDays(1), now.plusDays(6)));
		when(dbHelper.getLatestRevocationTime(keyId)).thenReturn(now.minusHours(1));
		assertEquals(Long.valueOf(5), service.getIACACrl().getCrlNumber());
		// no new revocation, but nextUpdate is closer than the refresh window
		when(dbHelper.getLatestCrl(keyId)).thenReturn(stored(root, 5, now.minusDays(6), now.plusHours(3)));
		when(dbHelper.getLatestRevocationTime(keyId)).thenReturn(null);
		IACACrlResponseDto response = service.getIACACrl();
		assertEquals(Long.valueOf(6), response.getCrlNumber());
		assertTrue(!"STORED".equals(response.getCrl()));
	}

	@Test
	public void crlValidityOutsideIsoLimitIsRejected() {
		generateRootCurrent();
		ReflectionTestUtils.setField(service, "iacaCrlValidityDays", 91);
		expectError("KER-KMS-005", () -> service.getIACACrl());
		ReflectionTestUtils.setField(service, "iacaCrlValidityDays", 0);
		expectError("KER-KMS-005", () -> service.getIACACrl());
	}
}
