package io.mosip.kernel.keymanagerservice.constant;

/**
 * RFC 5280 CRLReason values accepted for IACA key revocation.
 */
public enum RevocationReason {

	UNSPECIFIED(0), KEY_COMPROMISE(1), CA_COMPROMISE(2), AFFILIATION_CHANGED(3), SUPERSEDED(4),
	CESSATION_OF_OPERATION(5), PRIVILEGE_WITHDRAWN(9);

	private final int code;

	RevocationReason(int code) {
		this.code = code;
	}

	public int getCode() {
		return code;
	}

	/**
	 * @param name reason name; null or blank gives UNSPECIFIED
	 * @throws IllegalArgumentException when the name is not supported
	 */
	public static RevocationReason fromName(String name) {
		if (name == null || name.trim().isEmpty()) {
			return UNSPECIFIED;
		}
		return valueOf(name.trim().toUpperCase());
	}
}
