package io.mosip.kernel.keymanager.hsm.test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.LocalDateTime;

import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import io.mosip.kernel.core.keymanager.exception.KeystoreProcessingException;
import io.mosip.kernel.keymanager.hsm.util.AuthorityCertificateUtility;
import io.mosip.kernel.keymanagerservice.constant.IACAKeyConstants;
import io.mosip.kernel.keymanagerservice.dto.AuthorityCertificateParameters;
import io.mosip.kernel.keymanagerservice.dto.AuthorityCertificateParameters.Role;

public class AuthorityCertificateUtilityTest {

	private KeyPair rootKeys;
	private X509Certificate rootCert;

	@BeforeClass
	public static void registerProvider() {
		if (Security.getProvider("BC") == null) {
			Security.addProvider(new BouncyCastleProvider());
		}
	}

	static KeyPair ec(String curve) throws Exception {
		KeyPairGenerator g = KeyPairGenerator.getInstance("EC", "BC");
		g.initialize(new ECGenParameterSpec(curve));
		return g.generateKeyPair();
	}

	static AuthorityCertificateParameters params(Role role, int days) {
		AuthorityCertificateParameters p = new AuthorityCertificateParameters();
		p.setRole(role);
		p.setCommonName(role == Role.IACA_ROOT ? "Test IACA" : "Test DS");
		p.setOrganization("Test Org");
		p.setLocation("Bangalore");
		p.setState("KA");
		p.setCountry("in");
		p.setNotBefore(LocalDateTime.now().minusMinutes(1));
		p.setNotAfter(LocalDateTime.now().plusDays(days));
		p.setIssuerAltNameEmail("iaca@example.org");
		p.setIssuerAltNameUri("https://iaca.example.org");
		p.setCrlDistributionUrl("https://iaca.example.org/crl.crl");
		return p;
	}

	@Before
	public void setUp() throws Exception {
		rootKeys = ec("secp256r1");
		rootCert = AuthorityCertificateUtility.generateAuthorityX509Certificate(rootKeys.getPrivate(), null,
				rootKeys.getPublic(), params(Role.IACA_ROOT, 365 * 8), "BC");
	}

	@Test
	public void rootProfile() throws Exception {
		assertEquals(3, rootCert.getVersion());
		assertEquals(0, rootCert.getBasicConstraints());
		assertTrue(rootCert.getCriticalExtensionOIDs().contains(Extension.basicConstraints.getId()));
		assertTrue(rootCert.getCriticalExtensionOIDs().contains(Extension.keyUsage.getId()));
		boolean[] ku = rootCert.getKeyUsage();
		assertTrue(ku[5] && ku[6]);
		assertFalse(ku[0]);
		assertArrayEquals(rootCert.getIssuerX500Principal().getEncoded(), rootCert.getSubjectX500Principal().getEncoded());
		assertTrue(rootCert.getSigAlgName().toUpperCase().contains("ECDSA"));
		X500Name subject = X500Name.getInstance(rootCert.getSubjectX500Principal().getEncoded());
		assertTrue(subject.getRDNs(BCStyle.C)[0].getFirst().getValue() instanceof DERPrintableString);
		assertEquals("IN", ((DERPrintableString) subject.getRDNs(BCStyle.C)[0].getFirst().getValue()).getString());
		assertEquals(0, subject.getRDNs(BCStyle.OU).length);
		assertNotNull(rootCert.getExtensionValue(Extension.issuerAlternativeName.getId()));
		assertNotNull(rootCert.getExtensionValue(Extension.cRLDistributionPoints.getId()));
		assertFalse(rootCert.getCriticalExtensionOIDs().contains(Extension.cRLDistributionPoints.getId()));
		assertFalse(rootCert.getCriticalExtensionOIDs().contains(Extension.issuerAlternativeName.getId()));
		AuthorityCertificateUtility.validateAuthorityCertificate(rootCert, null);
	}

	@Test
	public void rootSerialIsPositiveAndRandom() throws Exception {
		X509Certificate other = AuthorityCertificateUtility.generateAuthorityX509Certificate(rootKeys.getPrivate(),
				null, rootKeys.getPublic(), params(Role.IACA_ROOT, 100), "BC");
		BigInteger s1 = rootCert.getSerialNumber();
		assertTrue(s1.signum() > 0 && s1.bitLength() >= 63 && s1.toByteArray().length <= 20);
		assertFalse(s1.equals(other.getSerialNumber()));
	}

	@Test
	public void rootValidityCappedAtTwentyYears() throws Exception {
		AuthorityCertificateParameters p = params(Role.IACA_ROOT, 365 * 30);
		X509Certificate cert = AuthorityCertificateUtility.generateAuthorityX509Certificate(rootKeys.getPrivate(), null,
				rootKeys.getPublic(), p, "BC");
		long days = Duration.between(cert.getNotBefore().toInstant(), cert.getNotAfter().toInstant()).toDays();
		assertTrue("days=" + days, days <= 20 * 366 && days >= 20 * 365);
	}

	@Test
	public void rootWithoutStateOmitsStateAttribute() throws Exception {
		AuthorityCertificateParameters p = params(Role.IACA_ROOT, 100);
		p.setState(null);
		X509Certificate cert = AuthorityCertificateUtility.generateAuthorityX509Certificate(rootKeys.getPrivate(), null,
				rootKeys.getPublic(), p, "BC");
		assertEquals(0, X500Name.getInstance(cert.getSubjectX500Principal().getEncoded()).getRDNs(BCStyle.ST).length);
	}

	@Test
	public void documentSignerProfileForEcRsaAndK1Keys() throws Exception {
		KeyPair r1 = ec("secp256r1");
		KeyPair k1 = ec("secp256k1");
		KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA", "BC");
		rsaGen.initialize(2048);
		KeyPair rsa = rsaGen.generateKeyPair();
		for (KeyPair subjectKey : new KeyPair[] { r1, k1, rsa }) {
			X509Certificate ds = AuthorityCertificateUtility.generateAuthorityX509Certificate(rootKeys.getPrivate(),
					rootCert, subjectKey.getPublic(), params(Role.DOCUMENT_SIGNER, 1000), "BC");
			assertArrayEquals(rootCert.getSubjectX500Principal().getEncoded(), ds.getIssuerX500Principal().getEncoded());
			assertEquals(-1, ds.getBasicConstraints());
			assertTrue(ds.getKeyUsage()[0]);
			assertTrue(ds.getExtendedKeyUsage().contains(IACAKeyConstants.MDL_DS_EKU_OID));
			assertTrue(ds.getCriticalExtensionOIDs().contains(Extension.extendedKeyUsage.getId()));
			assertNotNull(ds.getExtensionValue(Extension.authorityKeyIdentifier.getId()));
			long days = Duration.between(ds.getNotBefore().toInstant(), ds.getNotAfter().toInstant()).toDays();
			assertTrue("days=" + days, days <= IACAKeyConstants.MAX_DS_VALIDITY_DAYS);
			X500Name subject = X500Name.getInstance(ds.getSubjectX500Principal().getEncoded());
			assertEquals("IN", ((DERPrintableString) subject.getRDNs(BCStyle.C)[0].getFirst().getValue()).getString());
			assertEquals(1, subject.getRDNs(BCStyle.ST).length); // copied from the IACA root
			assertEquals(0, subject.getRDNs(BCStyle.OU).length);
			// AKI must equal the IACA SKI
			byte[] akiExt = ds.getExtensionValue(Extension.authorityKeyIdentifier.getId());
			byte[] aki = org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
					.getInstance(JcaX509ExtensionUtils.parseExtensionValue(akiExt)).getKeyIdentifier();
			byte[] ski = org.bouncycastle.asn1.x509.SubjectKeyIdentifier.getInstance(JcaX509ExtensionUtils
					.parseExtensionValue(rootCert.getExtensionValue(Extension.subjectKeyIdentifier.getId())))
					.getKeyIdentifier();
			assertArrayEquals(ski, aki);
			AuthorityCertificateUtility.validateAuthorityCertificate(ds, rootCert);
		}
	}

	@Test
	public void documentSignerValidityCappedByIacaExpiry() throws Exception {
		AuthorityCertificateParameters rp = params(Role.IACA_ROOT, 100);
		X509Certificate shortRoot = AuthorityCertificateUtility.generateAuthorityX509Certificate(rootKeys.getPrivate(),
				null, rootKeys.getPublic(), rp, "BC");
		X509Certificate ds = AuthorityCertificateUtility.generateAuthorityX509Certificate(rootKeys.getPrivate(),
				shortRoot, ec("secp256r1").getPublic(), params(Role.DOCUMENT_SIGNER, 400), "BC");
		assertFalse(ds.getNotAfter().after(shortRoot.getNotAfter()));
	}

	@Test
	public void documentSignerValidityCappedAt457Days() throws Exception {
		X509Certificate ds = AuthorityCertificateUtility.generateAuthorityX509Certificate(rootKeys.getPrivate(),
				rootCert, ec("secp256r1").getPublic(), params(Role.DOCUMENT_SIGNER, 700), "BC");
		long days = Duration.between(ds.getNotBefore().toInstant(), ds.getNotAfter().toInstant()).toDays();
		assertTrue("days=" + days, days >= 456 && days <= 457);
	}

	@Test
	public void rejectsInvalidInputs() throws Exception {
		AuthorityCertificateParameters p = params(Role.IACA_ROOT, 100);
		p.setCountry("IND");
		expectFailure(p, null);
		p = params(Role.IACA_ROOT, 100);
		p.setCommonName(" ");
		expectFailure(p, null);
		p = params(Role.IACA_ROOT, 100);
		p.setIssuerAltNameEmail(null);
		p.setIssuerAltNameUri(null);
		expectFailure(p, null);
		p = params(Role.IACA_ROOT, 100);
		p.setCrlDistributionUrl(" ");
		expectFailure(p, null);
		// Root with an issuer, DS without an issuer
		expectFailure(params(Role.IACA_ROOT, 100), rootCert);
		expectFailure(params(Role.DOCUMENT_SIGNER, 100), null);
		// expired validity period
		p = params(Role.IACA_ROOT, 100);
		p.setNotAfter(p.getNotBefore().minusDays(1));
		expectFailure(p, null);
	}

	@Test
	public void rejectsNonEcSigner() throws Exception {
		KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA", "BC");
		rsaGen.initialize(2048);
		KeyPair rsa = rsaGen.generateKeyPair();
		try {
			AuthorityCertificateUtility.generateAuthorityX509Certificate(rsa.getPrivate(), null, rsa.getPublic(),
					params(Role.IACA_ROOT, 100), "BC");
			fail("RSA signer must be rejected");
		} catch (KeystoreProcessingException e) {
			assertTrue(e.getMessage().contains("EC"));
		}
	}

	@Test
	public void validationDetectsWrongIssuerAndSignature() throws Exception {
		KeyPair otherKeys = ec("secp256r1");
		X509Certificate otherRoot = AuthorityCertificateUtility.generateAuthorityX509Certificate(
				otherKeys.getPrivate(), null, otherKeys.getPublic(), params(Role.IACA_ROOT, 100), "BC");
		X509Certificate ds = AuthorityCertificateUtility.generateAuthorityX509Certificate(rootKeys.getPrivate(),
				rootCert, ec("secp256r1").getPublic(), params(Role.DOCUMENT_SIGNER, 100), "BC");
		// Same subject DN, different key: issuer bytes match but signature must fail.
		try {
			AuthorityCertificateUtility.validateAuthorityCertificate(ds, otherRoot);
			fail("signature mismatch must be detected");
		} catch (KeystoreProcessingException expected) {
			assertNotNull(expected.getMessage());
		}
		// A root certificate validated as DS (issuer supplied) violates the DS rules.
		try {
			AuthorityCertificateUtility.validateAuthorityCertificate(rootCert, rootCert);
			fail("root as DS must be rejected");
		} catch (KeystoreProcessingException expected) {
			assertNotNull(expected.getMessage());
		}
		// A DS validated as a root violates the root rules.
		try {
			AuthorityCertificateUtility.validateAuthorityCertificate(ds, null);
			fail("DS as root must be rejected");
		} catch (KeystoreProcessingException expected) {
			assertNotNull(expected.getMessage());
		}
	}

	private void expectFailure(AuthorityCertificateParameters p, X509Certificate signer) throws Exception {
		try {
			AuthorityCertificateUtility.generateAuthorityX509Certificate(rootKeys.getPrivate(), signer,
					rootKeys.getPublic(), p, "BC");
			fail("expected KeystoreProcessingException for " + p);
		} catch (KeystoreProcessingException expected) {
			assertNotNull(expected.getMessage());
		}
	}
}
