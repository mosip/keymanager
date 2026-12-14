package io.mosip.kernel.keymanagerservice.test.helper;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.junit4.SpringRunner;

import io.mosip.kernel.keymanagerservice.entity.CrlStore;
import io.mosip.kernel.keymanagerservice.entity.KeyRevocation;
import io.mosip.kernel.keymanagerservice.helper.KeymanagerDBHelper;
import io.mosip.kernel.keymanagerservice.test.KeymanagerTestBootApplication;

/** Runs the key_revoc and crl_store mappings and queries against the test schema. */
@SpringBootTest(classes = { KeymanagerTestBootApplication.class })
@RunWith(SpringRunner.class)
public class IACARevocationDBHelperTest {

	@Autowired
	private KeymanagerDBHelper dbHelper;

	@Test
	public void revokedKeysOfAnIssuerExcludeRootRowsAndAreOrdered() {
		String issuer = "AA" + UUID.randomUUID().toString().replace("-", "").substring(0, 20).toUpperCase();
		LocalDateTime now = LocalDateTime.now();
		dbHelper.storeRevokedKey(UUID.randomUUID().toString(), "CERTIFY_ISO_MDL", "RSA_2048_SIGN", "0A1B", "T1", issuer,
				now.minusHours(2), 1);
		dbHelper.storeRevokedKey(UUID.randomUUID().toString(), "CERTIFY_ISO_MDL", "", "0A1C", "T2", issuer,
				now.minusHours(1), 4);
		dbHelper.storeRevokedKey(UUID.randomUUID().toString(), "IACA_ROOT", "", "0A1D", "T3", issuer, now, 2);

		List<KeyRevocation> rows = dbHelper.getRevokedKeys(issuer);
		assertEquals(2, rows.size());
		assertEquals("0A1B", rows.get(0).getCertSerial());
		assertEquals(Integer.valueOf(4), rows.get(1).getReasonCode());
		assertEquals(now.minusHours(1).withNano(0), dbHelper.getLatestRevocationTime(issuer).withNano(0));
		assertNull(dbHelper.getLatestRevocationTime("NO_SUCH_ISSUER"));
	}

	@Test
	public void latestCrlIsTheOneWithTheHighestNumber() {
		String issuer = "BB" + UUID.randomUUID().toString().replace("-", "").substring(0, 20).toUpperCase();
		LocalDateTime now = LocalDateTime.now();
		assertNull(dbHelper.getLatestCrl(issuer));
		dbHelper.storeCrl("alias", issuer, 1, now.minusDays(2), now.plusDays(5), "CRL1");
		dbHelper.storeCrl("alias", issuer, 2, now.minusDays(1), now.plusDays(6), "CRL2");
		CrlStore latest = dbHelper.getLatestCrl(issuer);
		assertEquals(Long.valueOf(2), latest.getCrlNumber());
		assertEquals("CRL2", latest.getCrlData());
		assertTrue(latest.getNextUpdate().isAfter(latest.getThisUpdate()));
	}
}
