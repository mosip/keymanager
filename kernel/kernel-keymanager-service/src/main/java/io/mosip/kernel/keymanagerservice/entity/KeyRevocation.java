package io.mosip.kernel.keymanagerservice.entity;

import java.time.LocalDateTime;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.EqualsAndHashCode;
import lombok.NoArgsConstructor;

/**
 * Entity for the revoked IACA root and Document Signer keys.
 */
@Entity
@Table(name = "key_revoc")
@Data
@EqualsAndHashCode(callSuper = true)
@NoArgsConstructor
@AllArgsConstructor
public class KeyRevocation extends BaseEntity {

	/** Alias of the revoked key (same as key_alias.id). */
	@Id
	@Column(name = "id", nullable = false, length = 36)
	private String alias;

	@Column(name = "app_id", nullable = false, length = 36)
	private String applicationId;

	@Column(name = "ref_id", length = 128)
	private String referenceId;

	/** Serial number of the revoked certificate, hex. */
	@Column(name = "cert_serial", nullable = false, length = 64)
	private String certSerial;

	@Column(name = "cert_thumbprint", length = 128)
	private String certThumbprint;

	/** Authority Key Identifier of the revoked certificate, hex. */
	@Column(name = "issuer_key_id", nullable = false, length = 64)
	private String issuerKeyId;

	@Column(name = "revoc_dtimes", nullable = false)
	private LocalDateTime revocationTime;

	/** RFC 5280 CRLReason value. */
	@Column(name = "reason_code", nullable = false)
	private Integer reasonCode;
}
