package io.mosip.kernel.keymanager.hsm.util;

import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Objects;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import io.mosip.kernel.core.keymanager.exception.KeystoreProcessingException;
import io.mosip.kernel.keymanager.hsm.constant.KeymanagerErrorCode;
import io.mosip.kernel.keymanagerservice.constant.IACAKeyConstants;
import io.mosip.kernel.keymanagerservice.constant.KeymanagerConstant;
import io.mosip.kernel.keymanagerservice.dto.AuthorityCertificateParameters;
import io.mosip.kernel.keymanagerservice.dto.AuthorityCertificateParameters.Role;

/**
 * Builds and validates ISO/IEC 18013-5 (Annex B) authority certificates:
 * the IACA root (Table B.1) and the Document Signer (Table B.3).
 */
public class AuthorityCertificateUtility {

	private static final SecureRandom RANDOM = new SecureRandom();
	private static final String EC_SIGN_ALGORITHM = "SHA256withECDSA";
	private static final long TOLERANCE_SECONDS = 2;

	private AuthorityCertificateUtility() {
	}

	/**
	 * Generates an authority certificate.
	 *
	 * @param signPrivateKey private key of the issuer (the new key itself when self-signed)
	 * @param signerCert     issuer certificate; null for the self-signed IACA root
	 * @param publicKey      public key of the certificate subject
	 * @param params         certificate parameters (role decides the profile)
	 * @param providerName   JCA provider that holds the signing key
	 */
	public static X509Certificate generateAuthorityX509Certificate(PrivateKey signPrivateKey, X509Certificate signerCert,
			PublicKey publicKey, AuthorityCertificateParameters params, String providerName) {
		Objects.requireNonNull(signPrivateKey, "signPrivateKey");
		Objects.requireNonNull(publicKey, "publicKey");
		Objects.requireNonNull(params, "params");
		boolean root = Role.IACA_ROOT.equals(params.getRole());
		if (root == (signerCert != null)) {
			throw error("IACA root must be self-signed and a Document Signer must have an issuer certificate.");
		}
		String keyAlg = signPrivateKey.getAlgorithm();
		if (!("EC".equalsIgnoreCase(keyAlg) || "ECDSA".equalsIgnoreCase(keyAlg))) {
			throw error("Issuing key must be an EC key, found: " + keyAlg);
		}
		try {
			X500Name subject = root ? buildRootSubject(params) : buildDsSubject(params, signerCert);
			X500Name issuer = root ? subject
					: X500Name.getInstance(signerCert.getSubjectX500Principal().getEncoded());
			if (!root && subject.equals(issuer)) {
				throw error("Document Signer subject must differ from the IACA subject; configure distinct common names.");
			}

			Instant[] validity = computeValidity(params, root, signerCert);
			X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer, newSerial(),
					Date.from(validity[0]), Date.from(validity[1]), subject, publicKey);
			JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();

			GeneralNames issuerAltNames = buildIssuerAltNames(params);
			CRLDistPoint crlDp = buildCrlDistPoint(params);

			if (root) {
				builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
				builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
			} else {
				builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
				builder.addExtension(Extension.extendedKeyUsage, true,
						new ExtendedKeyUsage(KeyPurposeId.getInstance(
								new ASN1ObjectIdentifier(IACAKeyConstants.MDL_DS_EKU_OID))));
				builder.addExtension(Extension.authorityKeyIdentifier, false, buildAuthorityKeyId(signerCert, extUtils));
			}
			builder.addExtension(Extension.subjectKeyIdentifier, false, extUtils.createSubjectKeyIdentifier(publicKey));
			builder.addExtension(Extension.issuerAlternativeName, false, issuerAltNames);
			builder.addExtension(Extension.cRLDistributionPoints, false, crlDp);

			ContentSigner signer = new JcaContentSignerBuilder(EC_SIGN_ALGORITHM).setProvider(providerName)
					.build(signPrivateKey);
			X509CertificateHolder holder = builder.build(signer);
			if (KeymanagerConstant.BC_PROVIDER.equals(providerName)
					&& !KeymanagerConstant.EDDSA_KEY_TYPE.equals(publicKey.getAlgorithm())
					&& !KeymanagerConstant.XDH_ALGORITHM.equals(publicKey.getAlgorithm())) {
				return new JcaX509CertificateConverter().setProvider(providerName).getCertificate(holder);
			}
			return new JcaX509CertificateConverter().getCertificate(holder);
		} catch (OperatorCreationException | IOException | GeneralSecurityException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
	}

	/**
	 * Validates a generated authority certificate against the ISO profile.
	 *
	 * @param cert       certificate to validate
	 * @param issuerCert issuer certificate; null for a self-signed IACA root
	 * @throws KeystoreProcessingException when any rule is violated
	 */
	public static void validateAuthorityCertificate(X509Certificate cert, X509Certificate issuerCert) {
		boolean root = issuerCert == null;
		try {
			if (cert.getVersion() != 3) {
				throw error("Certificate version must be v3.");
			}
			BigInteger serial = cert.getSerialNumber();
			if (serial.signum() <= 0 || serial.bitLength() < 63 || serial.toByteArray().length > 20) {
				throw error("Serial number must be positive, at least 63 bits and at most 20 octets.");
			}
			X500Name subject = X500Name.getInstance(cert.getSubjectX500Principal().getEncoded());
			byte[] issuerBytes = cert.getIssuerX500Principal().getEncoded();
			byte[] expectedIssuer = root ? cert.getSubjectX500Principal().getEncoded()
					: issuerCert.getSubjectX500Principal().getEncoded();
			if (!Arrays.equals(issuerBytes, expectedIssuer)) {
				throw error("Issuer name must be byte-identical to the issuing IACA subject.");
			}
			RDN[] country = subject.getRDNs(BCStyle.C);
			if (country.length != 1 || !(country[0].getFirst().getValue() instanceof DERPrintableString)) {
				throw error("Country (C) is mandatory and must be a PrintableString.");
			}
			if (subject.getRDNs(BCStyle.CN).length != 1) {
				throw error("Common name (CN) is mandatory.");
			}
			boolean[] ku = cert.getKeyUsage();
			if (ku == null || !cert.getCriticalExtensionOIDs().contains(Extension.keyUsage.getId())) {
				throw error("KeyUsage must be present and critical.");
			}
			if (cert.getExtensionValue(Extension.subjectKeyIdentifier.getId()) == null
					|| cert.getExtensionValue(Extension.issuerAlternativeName.getId()) == null
					|| cert.getExtensionValue(Extension.cRLDistributionPoints.getId()) == null) {
				throw error("SubjectKeyIdentifier, IssuerAlternativeName and CRLDistributionPoints are mandatory.");
			}
			if (root) {
				if (cert.getBasicConstraints() != 0
						|| !cert.getCriticalExtensionOIDs().contains(Extension.basicConstraints.getId())) {
					throw error("IACA root requires critical BasicConstraints CA:TRUE, pathLen 0.");
				}
				if (!(ku[5] && ku[6]) || ku[0]) {
					throw error("IACA root KeyUsage must be keyCertSign and cRLSign only.");
				}
				long days = Duration.between(cert.getNotBefore().toInstant(), cert.getNotAfter().toInstant())
						.getSeconds();
				Instant maxEnd = cert.getNotBefore().toInstant().atZone(ZoneOffset.UTC)
						.plusYears(IACAKeyConstants.MAX_ROOT_VALIDITY_YEARS).toInstant();
				if (cert.getNotAfter().toInstant().isAfter(maxEnd.plusSeconds(TOLERANCE_SECONDS)) || days <= 0) {
					throw error("IACA root validity must not exceed 20 years.");
				}
				cert.verify(cert.getPublicKey());
			} else {
				if (cert.getBasicConstraints() != -1) {
					throw error("Document Signer must not carry BasicConstraints CA:TRUE.");
				}
				if (!ku[0] || ku[5] || ku[6]) {
					throw error("Document Signer KeyUsage must be digitalSignature only.");
				}
				List<String> eku = cert.getExtendedKeyUsage();
				if (eku == null || !eku.contains(IACAKeyConstants.MDL_DS_EKU_OID)
						|| !cert.getCriticalExtensionOIDs().contains(Extension.extendedKeyUsage.getId())) {
					throw error("Document Signer requires critical EKU " + IACAKeyConstants.MDL_DS_EKU_OID + ".");
				}
				if (cert.getExtensionValue(Extension.authorityKeyIdentifier.getId()) == null) {
					throw error("AuthorityKeyIdentifier is mandatory for a Document Signer.");
				}
				Instant nb = cert.getNotBefore().toInstant();
				if (cert.getNotAfter().toInstant().isAfter(nb.plus(IACAKeyConstants.MAX_DS_VALIDITY_DAYS,
						ChronoUnit.DAYS).plusSeconds(TOLERANCE_SECONDS))) {
					throw error("Document Signer validity must not exceed " + IACAKeyConstants.MAX_DS_VALIDITY_DAYS
							+ " days.");
				}
				if (cert.getNotAfter().after(issuerCert.getNotAfter())) {
					throw error("Document Signer must not outlive its IACA certificate.");
				}
				cert.verify(issuerCert.getPublicKey());
			}
		} catch (KeystoreProcessingException e) {
			throw e;
		} catch (GeneralSecurityException | RuntimeException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
	}

	private static BigInteger newSerial() {
		BigInteger serial;
		do {
			serial = new BigInteger(159, RANDOM); // positive, up to 159 bits (< 20 octets)
		} while (serial.bitLength() < 128);
		return serial;
	}

	private static String requireText(String value, String name) {
		if (value == null || value.trim().isEmpty()) {
			throw error(name + " is mandatory.");
		}
		return value.trim();
	}

	private static String countryOf(AuthorityCertificateParameters params) {
		String country = requireText(params.getCountry(), "Country").toUpperCase();
		if (!country.matches("[A-Z]{2}")) {
			throw error("Country must be a two letter ISO 3166-1 alpha-2 code.");
		}
		return country;
	}

	private static boolean hasText(String v) {
		return v != null && !v.trim().isEmpty();
	}

	private static X500Name buildRootSubject(AuthorityCertificateParameters p) {
		X500NameBuilder b = new X500NameBuilder(BCStyle.INSTANCE);
		b.addRDN(BCStyle.C, new DERPrintableString(countryOf(p)));
		if (hasText(p.getState())) {
			b.addRDN(BCStyle.ST, p.getState().trim());
		}
		if (hasText(p.getOrganization())) {
			b.addRDN(BCStyle.O, p.getOrganization().trim());
		}
		b.addRDN(BCStyle.CN, requireText(p.getCommonName(), "Common name"));
		return b.build();
	}

	private static X500Name buildDsSubject(AuthorityCertificateParameters p, X509Certificate signerCert) {
		X500Name issuer = X500Name.getInstance(signerCert.getSubjectX500Principal().getEncoded());
		X500NameBuilder b = new X500NameBuilder(BCStyle.INSTANCE);
		RDN[] c = issuer.getRDNs(BCStyle.C);
		if (c.length == 0) {
			throw error("IACA certificate has no country (C).");
		}
		b.addRDN(c[0].getFirst()); // DS country is the IACA country
		RDN[] st = issuer.getRDNs(BCStyle.ST);
		if (st.length > 0) {
			b.addRDN(st[0].getFirst()); // ST is copied from the IACA when present
		}
		if (hasText(p.getOrganization())) {
			b.addRDN(BCStyle.O, p.getOrganization().trim());
		}
		if (hasText(p.getLocation())) {
			b.addRDN(BCStyle.L, p.getLocation().trim());
		}
		b.addRDN(BCStyle.CN, requireText(p.getCommonName(), "Common name"));
		return b.build();
	}

	private static Instant[] computeValidity(AuthorityCertificateParameters p, boolean root,
			X509Certificate signerCert) {
		ZoneId zone = ZoneId.systemDefault();
		Instant notBefore = p.getNotBefore().atZone(zone).toInstant().truncatedTo(ChronoUnit.SECONDS);
		Instant notAfter = p.getNotAfter().atZone(zone).toInstant().truncatedTo(ChronoUnit.SECONDS);
		Instant cap = root
				? notBefore.atZone(ZoneOffset.UTC).plusYears(IACAKeyConstants.MAX_ROOT_VALIDITY_YEARS).toInstant()
				: notBefore.plus(IACAKeyConstants.MAX_DS_VALIDITY_DAYS, ChronoUnit.DAYS);
		if (notAfter.isAfter(cap)) {
			notAfter = cap;
		}
		if (!root) {
			Instant issuerEnd = signerCert.getNotAfter().toInstant();
			if (notAfter.isAfter(issuerEnd)) {
				notAfter = issuerEnd;
			}
		}
		if (!notAfter.isAfter(notBefore)) {
			throw error("Certificate validity period is empty.");
		}
		return new Instant[] { notBefore, notAfter };
	}

	private static GeneralNames buildIssuerAltNames(AuthorityCertificateParameters p) {
		boolean email = hasText(p.getIssuerAltNameEmail());
		boolean uri = hasText(p.getIssuerAltNameUri());
		if (!email && !uri) {
			throw error("Issuer alternative name (email or URI) is mandatory.");
		}
		GeneralName[] names;
		if (email && uri) {
			names = new GeneralName[] { new GeneralName(GeneralName.rfc822Name, p.getIssuerAltNameEmail().trim()),
					new GeneralName(GeneralName.uniformResourceIdentifier, p.getIssuerAltNameUri().trim()) };
		} else if (email) {
			names = new GeneralName[] { new GeneralName(GeneralName.rfc822Name, p.getIssuerAltNameEmail().trim()) };
		} else {
			names = new GeneralName[] {
					new GeneralName(GeneralName.uniformResourceIdentifier, p.getIssuerAltNameUri().trim()) };
		}
		return new GeneralNames(names);
	}

	private static CRLDistPoint buildCrlDistPoint(AuthorityCertificateParameters p) {
		String url = requireText(p.getCrlDistributionUrl(), "CRL distribution URL");
		GeneralNames names = new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, url));
		return new CRLDistPoint(new DistributionPoint[] {
				new DistributionPoint(new DistributionPointName(names), null, null) });
	}

	private static AuthorityKeyIdentifier buildAuthorityKeyId(X509Certificate signerCert, JcaX509ExtensionUtils utils)
			throws IOException {
		byte[] ext = signerCert.getExtensionValue(Extension.subjectKeyIdentifier.getId());
		if (ext != null) {
			byte[] id = SubjectKeyIdentifier.getInstance(JcaX509ExtensionUtils.parseExtensionValue(ext))
					.getKeyIdentifier();
			return new AuthorityKeyIdentifier(id);
		}
		SubjectKeyIdentifier ski = utils.createSubjectKeyIdentifier(signerCert.getPublicKey());
		return new AuthorityKeyIdentifier(ski.getKeyIdentifier());
	}

	private static KeystoreProcessingException error(String detail) {
		return new KeystoreProcessingException(KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorCode(),
				KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorMessage() + detail);
	}
}
