package io.mosip.kernel.keymanagerservice.dto;

import io.mosip.kernel.core.keymanager.model.CertificateParameters;
import lombok.Data;
import lombok.EqualsAndHashCode;
import lombok.NoArgsConstructor;

/**
 * Certificate parameters for ISO/IEC 18013-5 authority certificates
 * (IACA root and Document Signer).
 */
@Data
@NoArgsConstructor
@EqualsAndHashCode(callSuper = false)
public class AuthorityCertificateParameters extends CertificateParameters {

	/** Profile of the certificate to build. */
	public enum Role {
		IACA_ROOT, DOCUMENT_SIGNER
	}

	private Role role = Role.DOCUMENT_SIGNER;

	/** Issuer Alternative Name rfc822Name (email); optional if URI is given. */
	private String issuerAltNameEmail;

	/** Issuer Alternative Name URI; optional if email is given. */
	private String issuerAltNameUri;

	/** CRL distribution point URI. */
	private String crlDistributionUrl;
}
