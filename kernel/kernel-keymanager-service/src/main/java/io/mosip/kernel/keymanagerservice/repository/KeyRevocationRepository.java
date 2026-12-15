package io.mosip.kernel.keymanagerservice.repository;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import io.mosip.kernel.keymanagerservice.entity.KeyRevocation;

@Repository
public interface KeyRevocationRepository extends JpaRepository<KeyRevocation, String> {

	/** Revoked keys listed on the CRL of an issuer, excluding the given (root) application id. */
	List<KeyRevocation> findByIssuerKeyIdAndApplicationIdNotOrderByRevocationTimeAsc(String issuerKeyId,
			String applicationId);

	/** Latest revocation of an issuer, excluding the given (root) application id. */
	KeyRevocation findTopByIssuerKeyIdAndApplicationIdNotOrderByRevocationTimeDesc(String issuerKeyId,
			String applicationId);
}
