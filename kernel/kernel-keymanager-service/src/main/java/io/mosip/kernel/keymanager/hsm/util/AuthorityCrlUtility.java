package io.mosip.kernel.keymanager.hsm.util;

import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.encoders.Hex;

import io.mosip.kernel.core.keymanager.exception.KeystoreProcessingException;
import io.mosip.kernel.keymanager.hsm.constant.KeymanagerErrorCode;

/**
 * Builds the CRL of an IACA root key and reads key identifiers from certificates.
 */
public class AuthorityCrlUtility {

	private static final String EC_SIGN_ALGORITHM = "SHA256withECDSA";

	private AuthorityCrlUtility() {
	}

	/** A revoked certificate entry of the CRL. */
	public static class RevokedEntry {
		private final BigInteger serial;
		private final Date revocationDate;
		private final int reason;

		public RevokedEntry(BigInteger serial, Date revocationDate, int reason) {
			this.serial = serial;
			this.revocationDate = revocationDate;
			this.reason = reason;
		}
	}

	/**
	 * Builds a v2 CRL signed by the IACA root key and checks the signature.
	 *
	 * @param rootPrivateKey IACA root private key
	 * @param rootCert       IACA root certificate (issuer of the CRL)
	 * @param entries        revoked certificates
	 * @param providerName   JCA provider holding the signing key
	 */
	public static X509CRL generateCrl(PrivateKey rootPrivateKey, X509Certificate rootCert,
			List<RevokedEntry> entries, Date thisUpdate, Date nextUpdate, long crlNumber, String providerName) {
		try {
			X509v2CRLBuilder builder = new X509v2CRLBuilder(
					X500Name.getInstance(rootCert.getSubjectX500Principal().getEncoded()), thisUpdate);
			builder.setNextUpdate(nextUpdate);
			for (RevokedEntry entry : entries) {
				builder.addCRLEntry(entry.serial, entry.revocationDate, entry.reason);
			}
			JcaX509ExtensionUtils utils = new JcaX509ExtensionUtils();
			builder.addExtension(Extension.authorityKeyIdentifier, false,
					new AuthorityKeyIdentifier(Hex.decode(getSubjectKeyIdHex(rootCert))));
			builder.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.valueOf(crlNumber)));
			ContentSigner signer = new JcaContentSignerBuilder(EC_SIGN_ALGORITHM).setProvider(providerName)
					.build(rootPrivateKey);
			X509CRLHolder holder = builder.build(signer);
			X509CRL crl = new JcaX509CRLConverter().getCRL(holder);
			crl.verify(rootCert.getPublicKey());
			return crl;
		} catch (OperatorCreationException | GeneralSecurityException | IOException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
	}

	/** @return upper case hex of the Subject Key Identifier of the certificate. */
	public static String getSubjectKeyIdHex(X509Certificate cert) {
		try {
			byte[] ext = cert.getExtensionValue(Extension.subjectKeyIdentifier.getId());
			if (ext == null) {
				return Hex.toHexString(new JcaX509ExtensionUtils().createSubjectKeyIdentifier(cert.getPublicKey())
						.getKeyIdentifier()).toUpperCase();
			}
			return Hex.toHexString(SubjectKeyIdentifier.getInstance(JcaX509ExtensionUtils.parseExtensionValue(ext))
					.getKeyIdentifier()).toUpperCase();
		} catch (IOException | GeneralSecurityException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
	}

	/**
	 * @return upper case hex of the Authority Key Identifier of the certificate;
	 *         for a certificate without one (a self-signed root) its own Subject Key Identifier.
	 */
	public static String getAuthorityKeyIdHex(X509Certificate cert) {
		try {
			byte[] ext = cert.getExtensionValue(Extension.authorityKeyIdentifier.getId());
			if (ext == null) {
				return getSubjectKeyIdHex(cert);
			}
			byte[] id = AuthorityKeyIdentifier.getInstance(JcaX509ExtensionUtils.parseExtensionValue(ext))
					.getKeyIdentifier();
			return id == null ? getSubjectKeyIdHex(cert) : Hex.toHexString(id).toUpperCase();
		} catch (IOException e) {
			throw new KeystoreProcessingException(KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorCode(),
					KeymanagerErrorCode.CERTIFICATE_PROCESSING_ERROR.getErrorMessage() + e.getMessage(), e);
		}
	}
}
