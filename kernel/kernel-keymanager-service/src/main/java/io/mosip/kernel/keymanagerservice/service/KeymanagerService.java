package io.mosip.kernel.keymanagerservice.service;

import java.util.Optional;

import io.mosip.kernel.keymanagerservice.dto.AllCertificatesDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CSRGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.IACACrlResponseDto;
import io.mosip.kernel.keymanagerservice.dto.RevokeIACAKeyRequestDto;
import io.mosip.kernel.keymanagerservice.dto.RevokeIACAKeyResponseDto;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateResponseDto;
import io.mosip.kernel.keymanagerservice.dto.PublicKeyResponse;
import io.mosip.kernel.keymanagerservice.dto.RevokeKeyRequestDto;
import io.mosip.kernel.keymanagerservice.dto.RevokeKeyResponseDto;
import io.mosip.kernel.keymanagerservice.dto.SignatureCertificate;
import io.mosip.kernel.keymanagerservice.dto.SymmetricKeyGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.SymmetricKeyGenerateResponseDto;
import io.mosip.kernel.keymanagerservice.dto.SymmetricKeyRequestDto;
import io.mosip.kernel.keymanagerservice.dto.SymmetricKeyResponseDto;
import io.mosip.kernel.keymanagerservice.dto.UploadCertificateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.UploadCertificateResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CertificateChainResponseDto;

/**
 * This interface provides the methods which can be used for Key management
 * 
 * @author Dharmesh Khandelwal
 * @author Urvil Joshi
 * @since 1.0.0
 *
 */
public interface KeymanagerService {

	/**
	 * Function to decrypt symmetric key
	 * 
	 * @param symmetricKeyRequestDto symmetricKeyRequestDto
	 * @return {@link SymmetricKeyResponseDto} instance
	 */
	public SymmetricKeyResponseDto decryptSymmetricKey(SymmetricKeyRequestDto symmetricKeyRequestDto);

	/**
	 * Function to get public key
	 * 
	 * @param applicationId applicationId
	 * @param timeStamp     timeStamp
	 * @param referenceId   referenceId
	 * @return {@link PublicKeyResponse} instance
	 */
	//public PublicKeyResponse<String> getPublicKey(String applicationId, String timeStamp, Optional<String> referenceId);

	public PublicKeyResponse<String> getSignPublicKey(String applicationId, String timeStamp, Optional<String> referenceId);

	public SignatureCertificate getSignatureCertificate(String applicationId, Optional<String> referenceId,	String timestamp);

	/**
	 * Function to generate Master key pair in the HSM specified in config.
	 * 
	 * @param KeyPairGenerateRequestDto request
	 * @return {@link KeyPairGenerateResponseDto} instance
	 */
	public KeyPairGenerateResponseDto generateMasterKey(String objectType, KeyPairGenerateRequestDto request);

	/**
	 * Generates an ISO/IEC 18013-5 authority key: the IACA root (IACA_ROOT) or a
	 * Document Signer key (CERTIFY_ISO_MDL) signed by the IACA root.
	 *
	 * @param objectType response object type (CSR or CERTIFICATE)
	 * @param request    {@link KeyPairGenerateRequestDto} request
	 * @return {@link KeyPairGenerateResponseDto} instance
	 */
	public KeyPairGenerateResponseDto generateIACAKey(String objectType, KeyPairGenerateRequestDto request);

	/**
	 * Revokes the current IACA root or Document Signer key, optionally generating a new one.
	 *
	 * @param request {@link RevokeIACAKeyRequestDto} request
	 * @return {@link RevokeIACAKeyResponseDto} instance
	 */
	public RevokeIACAKeyResponseDto revokeIACAKey(RevokeIACAKeyRequestDto request);

	/**
	 * Returns the CRL signed by the active IACA root key.
	 *
	 * @return {@link IACACrlResponseDto} instance
	 */
	public IACACrlResponseDto getIACACrl();

	/**
	 * Function to get certificate for the provided appId & refId.
	 * 
	 * @param Application ID  appId
	 * @param Reference ID  refId
	 * @return {@link KeyPairGenerateResponseDto} instance
	 */
	public KeyPairGenerateResponseDto getCertificate(String appId, Optional<String> refId);

	/**
	 * Function to generate CSR for the provided appId & refId.
	 * 
	 * @param CSRGenerateRequestDto request
	 * @return {@link CSRGenerateRequestDto} instance
	 */
	public KeyPairGenerateResponseDto generateCSR(CSRGenerateRequestDto csrGenRequestDto);

	/**
	 * Function to upload certificate for the provided appId & refId.
	 * 
	 * @param UploadCertificateRequestDto request
	 * @return {@link UploadCertificateResponseDto} instance
	 */
	public UploadCertificateResponseDto uploadCertificate(UploadCertificateRequestDto uploadCertRequestDto);

	/**
	 * Function to upload other domain certificate for the provided appId & refId.
	 * 
	 * @param UploadCertificateRequestDto request
	 * @return {@link UploadCertificateResponseDto} instance
	 */
	public UploadCertificateResponseDto uploadOtherDomainCertificate(UploadCertificateRequestDto uploadCertRequestDto);


	/**
	 * Function to generate Symmetric key for the provided appId & refId.
	 * 
	 * @param SymmetricKeyGenerateRequestDto symGenRequestDto
	 * @return {@link SymmetricKeyGenerateRequestDto} instance
	 */
	public SymmetricKeyGenerateResponseDto generateSymmetricKey(SymmetricKeyGenerateRequestDto symGenRequestDto);

	/**
	 * Check certificate exists for the provided appId & refId.
	 * 
	 * @param UploadCertificateRequestDto uploadCertRequestDto
	 * @return {@link UploadCertificateResponseDto} instance
	 */
	//public UploadCertificateResponseDto isCertificateExists(UploadCertificateRequestDto uploadCertRequestDto);

	/**
	 * Key Revocation for the provided appId & refId.
	 * 
	 * @param RevokeKeyRequestDto revokeKeyRequestDto
	 * @return {@link RevokeKeyResponseDto} instance
	 */
	public RevokeKeyResponseDto revokeKey(RevokeKeyRequestDto revokeKeyRequestDto);

	/**
	 * Function to get all the certificates for the provided appId & refId.
	 * 
	 * @param Application ID  appId
	 * @param Reference ID  refId
	 * @return {@link AllCertificatesDataResponseDto} instance
	 */
	public AllCertificatesDataResponseDto getAllCertificates(String appId, Optional<String> refId);


	/**
	 * Function to generate ECC key for the provided app id and ref id.
	 * 
	 * @param objectType - return Object type can be a certificate or CSR
	 * @param request - request details like appId, refIds, etc.
	 * @return {@link KeyPairGenerateResponseDto} instance
	 */
	public KeyPairGenerateResponseDto generateECSignKey(String objectType, KeyPairGenerateRequestDto request);

	/**
	 * Function to get p7b certificate trust chain for the provided appId & refId.
	 *
	 * @param applicationId - application ID
	 * @param referenceId - reference ID
	 * @return {@link CertificateChainResponseDto} instance
	 */
	public CertificateChainResponseDto getCertificateChain(String applicationId, Optional<String> referenceId);

	/**
	 * Function to generate RSA key for the provided app id and ref id.
	 *
	 * @param objectType - return Object type can be a certificate or CSR
	 * @param request - request details like appId, refIds, etc.
	 * @return {@link KeyPairGenerateResponseDto} instance
	 */
	public KeyPairGenerateResponseDto generateRSASignKey(String objectType, KeyPairGenerateRequestDto request);

	/**
	 * Function to get certificate for the provided appId & refId.
	 *
	 * @param appId  appId
	 * @param refId  refId
	 * @param version - version of keymanager used by client
	 * @return {@link KeyPairGenerateResponseDto} instance
	 */
	public KeyPairGenerateResponseDto getCertificateV2(String appId, Optional<String> refId, Optional<String> version);
}
