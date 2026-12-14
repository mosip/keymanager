package io.mosip.kernel.keymanager.hsm.test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import io.mosip.kernel.keymanagerservice.constant.IACAKeyConstants;

public class IACAKeyConstantsTest {

	@Test
	public void allowedPairs() {
		assertTrue(IACAKeyConstants.isAuthorityKey("IACA_ROOT", ""));
		assertTrue(IACAKeyConstants.isAuthorityKey("IACA_ROOT", null));
		assertTrue(IACAKeyConstants.isAuthorityKey(" CERTIFY_ISO_MDL ", " "));
		for (String ref : new String[] { "EC_SECP256K1_SIGN", "EC_SECP256R1_SIGN", "ED25519_SIGN", "RSA_2048_SIGN" }) {
			assertTrue(ref, IACAKeyConstants.isAuthorityKey("CERTIFY_ISO_MDL", ref));
		}
	}

	@Test
	public void rejectedPairs() {
		assertFalse(IACAKeyConstants.isAuthorityKey("IACA_ROOT", "EC_SECP256R1_SIGN"));
		assertFalse(IACAKeyConstants.isAuthorityKey("CERTIFY_ISO_MDL", "X25519_ENC_KEY"));
		assertFalse(IACAKeyConstants.isAuthorityKey("ROOT", ""));
		assertFalse(IACAKeyConstants.isAuthorityKey(null, ""));
		assertFalse(IACAKeyConstants.isAuthorityKey("certify_iso_mdl", ""));
	}

	@Test
	public void rootDetection() {
		assertTrue(IACAKeyConstants.isIACARoot("IACA_ROOT", null));
		assertFalse(IACAKeyConstants.isIACARoot("CERTIFY_ISO_MDL", ""));
		assertFalse(IACAKeyConstants.isIACARoot("IACA_ROOT", "EC_SECP256R1_SIGN"));
	}
}
