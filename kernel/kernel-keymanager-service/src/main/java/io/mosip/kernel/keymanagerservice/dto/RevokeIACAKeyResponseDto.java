package io.mosip.kernel.keymanagerservice.dto;

import java.time.LocalDateTime;

import lombok.Data;

/**
 * Revoke IACA root / Document Signer key - response model.
 */
@Data
public class RevokeIACAKeyResponseDto {

	/** Status of the revocation. */
	private String status;

	/** Serial number (hex) of the revoked certificate. */
	private String revokedCertificateSerialNumber;

	/** PEM certificate of the new key, only when autoGenNewKey was requested. */
	private String certificate;

	private LocalDateTime timestamp;
}
