package io.mosip.kernel.keymanagerservice.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import io.mosip.kernel.keymanagerservice.entity.CrlStore;

@Repository
public interface CrlStoreRepository extends JpaRepository<CrlStore, String> {

	/** Latest CRL issued by an IACA root key. */
	CrlStore findTopByIssuerKeyIdOrderByCrlNumberDesc(String issuerKeyId);
}
