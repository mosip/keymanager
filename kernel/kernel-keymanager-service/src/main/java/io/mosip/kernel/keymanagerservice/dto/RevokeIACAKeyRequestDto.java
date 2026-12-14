package io.mosip.kernel.keymanagerservice.dto;

import jakarta.validation.constraints.NotBlank;

import io.mosip.kernel.keymanagerservice.constant.KeymanagerConstant;
import io.swagger.annotations.ApiModel;
import io.swagger.annotations.ApiModelProperty;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Revoke IACA root / Document Signer key - request model.
 */
@Data
@AllArgsConstructor
@NoArgsConstructor
@ApiModel(description = "Model representing the request to revoke an IACA root or Document Signer key.")
public class RevokeIACAKeyRequestDto {

	@ApiModelProperty(notes = "Application ID", example = "CERTIFY_ISO_MDL", required = true)
	@NotBlank(message = KeymanagerConstant.INVALID_REQUEST)
	private String applicationId;

	@ApiModelProperty(notes = "Reference ID, empty for the IACA root", example = "EC_SECP256R1_SIGN")
	private String referenceId;

	@ApiModelProperty(notes = "Generate a new key after the revocation and return its certificate", example = "false")
	private Boolean autoGenNewKey;

	@ApiModelProperty(notes = "RFC 5280 revocation reason: UNSPECIFIED (default), KEY_COMPROMISE, CA_COMPROMISE, "
			+ "AFFILIATION_CHANGED, SUPERSEDED, CESSATION_OF_OPERATION, PRIVILEGE_WITHDRAWN", example = "KEY_COMPROMISE")
	private String reasonCode;
}
