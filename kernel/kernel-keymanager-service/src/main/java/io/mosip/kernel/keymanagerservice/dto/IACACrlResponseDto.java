package io.mosip.kernel.keymanagerservice.dto;

import java.time.LocalDateTime;

import lombok.Data;

/**
 * IACA CRL response model.
 */
@Data
public class IACACrlResponseDto {

	/** DER encoded CRL, base64 URL-safe. */
	private String crl;

	private LocalDateTime thisUpdate;

	private LocalDateTime nextUpdate;

	private Long crlNumber;
}
