package io.mosip.kernel.keymanager.hsm.spi;

import io.mosip.kernel.keymanagerservice.dto.AuthorityCertificateParameters;

/**
 * Keystore capability to generate a key pair together with an ISO/IEC 18013-5
 * authority certificate (IACA root or Document Signer) in a single step.
 */
public interface AuthorityKeyStore {

	/**
	 * Generates a key pair of the given type, builds the authority certificate and
	 * stores both under the alias.
	 *
	 * @param alias        alias to store the new key under
	 * @param signKeyAlias alias of the issuing (IACA) key; null for a self-signed certificate
	 * @param certParams   authority certificate parameters
	 * @param keyType      "RSA", an EC curve name (e.g. secp256r1) or Ed25519
	 */
	void generateAndStoreAuthorityAsymmetricKey(String alias, String signKeyAlias,
			AuthorityCertificateParameters certParams, String keyType);
}
