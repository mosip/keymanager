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
 * Entity for the CRLs issued by the IACA root keys.
 */
@Entity
@Table(name = "crl_store")
@Data
@EqualsAndHashCode(callSuper = true)
@NoArgsConstructor
@AllArgsConstructor
public class CrlStore extends BaseEntity {

	@Id
	@Column(name = "id", nullable = false, length = 36)
	private String id;

	@Column(name = "issuer_alias", nullable = false, length = 36)
	private String issuerAlias;

	/** Subject Key Identifier of the issuing IACA root certificate, hex. */
	@Column(name = "issuer_key_id", nullable = false, length = 64)
	private String issuerKeyId;

	@Column(name = "crl_number", nullable = false)
	private Long crlNumber;

	@Column(name = "this_update", nullable = false)
	private LocalDateTime thisUpdate;

	@Column(name = "next_update", nullable = false)
	private LocalDateTime nextUpdate;

	/** DER encoded CRL, base64 URL-safe. */
	@Column(name = "crl_data", nullable = false)
	private String crlData;
}
