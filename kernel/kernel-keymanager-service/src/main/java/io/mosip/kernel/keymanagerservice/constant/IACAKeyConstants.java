package io.mosip.kernel.keymanagerservice.constant;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/**
 * Constants and allowed (applicationId, referenceId) pairs for ISO/IEC 18013-5
 * authority keys: the IACA root and the Document Signer (DS) keys.
 */
public final class IACAKeyConstants {

	private IACAKeyConstants() {
	}

	/** Application id of the IACA root key. */
	public static final String IACA_ROOT_APP_ID = "IACA_ROOT";

	/** Application id of the mDL Document Signer keys. */
	public static final String CERTIFY_ISO_MDL_APP_ID = "CERTIFY_ISO_MDL";

	/** ISO 18013-5 Document Signer extended key usage OID. */
	public static final String MDL_DS_EKU_OID = "1.0.18013.5.1.2";

	/** Maximum IACA root validity in years (ISO 18013-5 Table B.1). */
	public static final int MAX_ROOT_VALIDITY_YEARS = 20;

	/** Maximum DS certificate validity in days (ISO 18013-5 Table B.3). */
	public static final int MAX_DS_VALIDITY_DAYS = 457;

	private static final Map<String, Set<String>> ALLOWED = new HashMap<>();

	static {
		ALLOWED.put(IACA_ROOT_APP_ID, Collections.singleton(""));
		ALLOWED.put(CERTIFY_ISO_MDL_APP_ID, Set.of("", KeyReferenceIdConsts.EC_SECP256K1_SIGN.name(),
				KeyReferenceIdConsts.EC_SECP256R1_SIGN.name(), KeyReferenceIdConsts.ED25519_SIGN.name(),
				KeyReferenceIdConsts.RSA_2048_SIGN.name()));
	}

	/** Reference ids of the Document Signer keys (the empty reference id first). */
	public static java.util.List<String> getDocumentSignerReferenceIds() {
		return java.util.Arrays.asList("", KeyReferenceIdConsts.EC_SECP256K1_SIGN.name(),
				KeyReferenceIdConsts.EC_SECP256R1_SIGN.name(), KeyReferenceIdConsts.ED25519_SIGN.name(),
				KeyReferenceIdConsts.RSA_2048_SIGN.name());
	}

	private static String norm(String value) {
		return value == null ? "" : value.trim();
	}

	/** @return true when the pair is one of the allowed authority key pairs. */
	public static boolean isAuthorityKey(String appId, String refId) {
		Set<String> refs = ALLOWED.get(norm(appId));
		return refs != null && refs.contains(norm(refId));
	}

	/** @return true when the pair identifies the IACA root key. */
	public static boolean isIACARoot(String appId, String refId) {
		return IACA_ROOT_APP_ID.equals(norm(appId)) && norm(refId).isEmpty();
	}
}
