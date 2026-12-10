//dgb_api.h - Dynamic API Resolution for DumpGuard BOF
#ifndef DGB_API_H
#define DGB_API_H

#include "dgb_types.h"

#ifdef BOF
#include "beacon.h"
#endif


//API Context - Holds resolved function pointers

typedef struct _DG_API_CONTEXT {
    //module handles
    HMODULE hSecur32;
    HMODULE hSspiCli;
    HMODULE hNtdll;
    HMODULE hCryptdll;
    HMODULE hBCrypt;
    HMODULE hWs2_32;
    HMODULE hAdvapi32;
    HMODULE hMsasn1;
    HMODULE hWldap32;
    HMODULE hNetapi32;
    HMODULE hRpcrt4;
    HMODULE hCrypt32;

    //SSPI functions
    PFN_AcquireCredentialsHandleW pAcquireCredentialsHandleW;
    PFN_InitializeSecurityContextW pInitializeSecurityContextW;
    PFN_AcceptSecurityContext pAcceptSecurityContext;
    PFN_FreeContextBuffer pFreeContextBuffer;
    PFN_DeleteSecurityContext pDeleteSecurityContext;
    PFN_FreeCredentialsHandle pFreeCredentialsHandle;
    PFN_QueryContextAttributesW pQueryContextAttributesW;
    PFN_CompleteAuthToken pCompleteAuthToken;

    //cryptdll functions
    PFN_CD_LOCATE_CSYSTEM pCDLocateCSystem;
    PFN_CD_LOCATE_CHECKSUM pCDLocateCheckSum;

    //bCrypt functions
    PFN_BCryptOpenAlgorithmProvider pBCryptOpenAlgorithmProvider;
    PFN_BCryptCloseAlgorithmProvider pBCryptCloseAlgorithmProvider;
    PFN_BCryptGetProperty pBCryptGetProperty;
    PFN_BCryptCreateHash pBCryptCreateHash;
    PFN_BCryptHashData pBCryptHashData;
    PFN_BCryptFinishHash pBCryptFinishHash;
    PFN_BCryptDestroyHash pBCryptDestroyHash;
    PFN_BCryptGenerateSymmetricKey pBCryptGenerateSymmetricKey;
    PFN_BCryptEncrypt pBCryptEncrypt;
    PFN_BCryptDecrypt pBCryptDecrypt;
    PFN_BCryptDestroyKey pBCryptDestroyKey;
    PFN_BCryptSetProperty pBCryptSetProperty;
    PFN_BCryptGenRandom pBCryptGenRandom;

    //identity functions
    PFN_GetUserNameExW pGetUserNameExW;   //secur32.dll
    PFN_GetUserNameW pGetUserNameW;       //advapi32.dll

    //advapi32 token functions (own-luid resolution for triage mode)
    BOOL (WINAPI* pOpenProcessToken)(HANDLE, DWORD, PHANDLE);
    BOOL (WINAPI* pGetTokenInformation)(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD);
    BOOL (WINAPI* pImpersonateLoggedOnUser)(HANDLE);   //target-all impersonation loop
    BOOL (WINAPI* pRevertToSelf)(void);
    BOOL (WINAPI* pLookupAccountSidW)(LPCWSTR, PSID, LPWSTR, LPDWORD, LPWSTR, LPDWORD, PSID_NAME_USE);

    //LSA session enumeration (triage mode, requires SeTcbPrivilege)
    NTSTATUS (NTAPI* pLsaEnumerateLogonSessions)(PULONG, PLUID*);
    NTSTATUS (NTAPI* pLsaGetLogonSessionData)(PLUID, PSECURITY_LOGON_SESSION_DATA*);

    //wldap32 functions (addcomputer mode)
    PFN_ldap_sslinitW pLdapSslInit;
    PFN_ldap_initW pLdapInit;
    PFN_ldap_set_optionW pLdapSetOption;
    PFN_ldap_sasl_bind_sW pLdapSaslBindS;
    PFN_ldap_bind_sW pLdapBindS;
    PFN_ldap_add_sW pLdapAddS;
    PFN_ldap_modify_sW pLdapModifyS;
    PFN_ldap_delete_sW pLdapDeleteS;
    PFN_ldap_unbind pLdapUnbind;
    PFN_ldap_get_optionW pLdapGetOption;
    PFN_ldap_memfreeW pLdapMemFree;
    PFN_LdapGetLastError pLdapGetLastError;
    PFN_ldap_search_sW pLdapSearchS;
    PFN_ldap_first_entry pLdapFirstEntry;
    PFN_ldap_next_entry pLdapNextEntry;
    PFN_ldap_count_entries pLdapCountEntries;
    PFN_ldap_get_dnW pLdapGetDn;
    PFN_ldap_get_valuesW pLdapGetValues;
    PFN_ldap_value_freeW pLdapValueFree;
    PFN_ldap_msgfree pLdapMsgfree;

    //netapi32 functions (DC locator for addcomputer mode)
    PFN_DsGetDcNameW pDsGetDcName;
    PFN_NetApiBufferFree pNetApiBufferFree;

    //rpcrt4 message pickling (ntlmv2 CredIso NDR via the MIDL engine)
    PFN_MesEncodeDynBufferHandleCreate pMesEncodeDynBufferHandleCreate;
    PFN_MesBufferHandleReset pMesBufferHandleReset;
    PFN_MesHandleFree pMesHandleFree;
    PFN_NdrMesTypeAlignSize3 pNdrMesTypeAlignSize3;
    PFN_NdrMesTypeEncode3 pNdrMesTypeEncode3;
    PFN_NdrMesTypeDecode3 pNdrMesTypeDecode3;

    //crypt32 (runtime self-signed cert for credssp binding hash)
    PFN_CertCreateSelfSignCertificate pCertCreateSelfSignCertificate;
    PFN_CertStrToNameW pCertStrToNameW;

    //winsock functions
    PFN_WSAStartup pWSAStartup;
    PFN_WSACleanup pWSACleanup;
    PFN_socket pSocket;
    PFN_connect pConnect;
    PFN_send pSend;
    PFN_recv pRecv;
    PFN_closesocket pClosesocket;
    PFN_gethostbyname pGethostbyname;
    PFN_htons pHtons;
    PFN_htonl pHtonl;
    PFN_ntohs pNtohs;
    PFN_ntohl pNtohl;
    PFN_select pSelect;
    PFN_ioctlsocket pIoctlsocket;
    PFN_setsockopt pSetsockopt;

    //kernel32 functions
    void (WINAPI* pGetSystemTime)(LPSYSTEMTIME);
    DWORD (WINAPI* pGetEnvironmentVariableW)(LPCWSTR, LPWSTR, DWORD);
    DWORD (WINAPI* pGetTickCount)(void);
    BOOL (WINAPI* pSystemTimeToFileTime)(const SYSTEMTIME*, LPFILETIME);
    BOOL (WINAPI* pFileTimeToSystemTime)(const FILETIME*, LPSYSTEMTIME);

    //LSA functions (for NTLM extraction)
    NTSTATUS (NTAPI* pLsaConnectUntrusted)(PHANDLE);
    NTSTATUS (NTAPI* pLsaLookupAuthenticationPackage)(HANDLE, PLSA_STRING, PULONG);
    NTSTATUS (NTAPI* pLsaCallAuthenticationPackage)(HANDLE, ULONG, PVOID, ULONG, PVOID*, PULONG, PNTSTATUS);
    NTSTATUS (NTAPI* pLsaFreeReturnBuffer)(PVOID);
    NTSTATUS (NTAPI* pLsaDeregisterLogonProcess)(HANDLE);

    //msasn1 functions
    void* pASN1_CreateModule;
    void* pASN1_CloseModule;
    void* pASN1_CreateEncoder;
    void* pASN1_Encode;
    void* pASN1_CloseEncoder;
    void* pASN1_CreateDecoder;
    void* pASN1_Decode;
    void* pASN1_CloseDecoder;
    void* pASN1_FreeEncoded;
    void* pASN1_FreeDecoded;

    //initialization state
    BOOL bInitialized;
    BOOL bWsaStarted;
} DGB_API_CONTEXT;

extern DGB_API_CONTEXT g_api;


//initialize all API function pointers
BOOL DgbApiInit(void);

//cleanup (unload DLLs)
void DgbApiCleanup(void);

//initialize SSPI functions
BOOL DgbApiInitSspi(void);

//initialize cryptdll functions
BOOL DgbApiInitCryptdll(void);

//initialize BCrypt functions
BOOL DgbApiInitBCrypt(void);

//initialize Winsock
BOOL DgbApiInitWinsock(void);

//initialize wldap32 (addcomputer mode)
BOOL DgbApiInitWldap32(void);

//initialize netapi32 (DC locator for addcomputer mode)
BOOL DgbApiInitNetapi32(void);

//initialize rpcrt4 (message pickling for ntlmv2)
BOOL DgbApiInitRpcrt4(void);

//initialize crypt32 (runtime self-signed cert generation)
BOOL DgbApiInitCrypt32(void);

//initialize LSA functions
BOOL DgbApiInitLsa(void);

//initialize msasn1 functions
BOOL DgbApiInitMsasn1(void);


//SSPI wrappers
SECURITY_STATUS DgbAcquireCredentialsHandleW(
    LPWSTR pszPrincipal,
    LPWSTR pszPackage,
    ULONG fCredentialUse,
    PLUID pLogonId,
    PVOID pAuthData,
    SEC_GET_KEY_FN pGetKeyFn,
    PVOID pvGetKeyArgument,
    PCredHandle phCredential,
    PTimeStamp ptsExpiry);

SECURITY_STATUS DgbInitializeSecurityContextW(
    PCredHandle phCredential,
    PCtxtHandle phContext,
    LPWSTR pszTargetName,
    ULONG fContextReq,
    ULONG Reserved1,
    ULONG TargetDataRep,
    PSecBufferDesc pInput,
    ULONG Reserved2,
    PCtxtHandle phNewContext,
    PSecBufferDesc pOutput,
    PULONG pfContextAttr,
    PTimeStamp ptsExpiry);

SECURITY_STATUS DgbFreeContextBuffer(PVOID pvContextBuffer);

SECURITY_STATUS DgbDeleteSecurityContext(PCtxtHandle phContext);

SECURITY_STATUS DgbFreeCredentialsHandle(PCredHandle phCredential);

//cryptdll wrappers
NTSTATUS DgbCDLocateCSystem(int32_t etype, KERB_ECRYPT** ppCSystem);
NTSTATUS DgbCDLocateCheckSum(int32_t ctype, KERB_CHECKSUM_ENGINE** ppCheckSum);

//bCrypt wrappers
NTSTATUS DgbBCryptOpenAlgorithmProvider(BCRYPT_ALG_HANDLE* phAlgorithm, LPCWSTR pszAlgId, LPCWSTR pszImplementation, ULONG dwFlags);
NTSTATUS DgbBCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE hAlgorithm, ULONG dwFlags);
NTSTATUS DgbBCryptGetProperty(BCRYPT_HANDLE hObject, LPCWSTR pszProperty, PUCHAR pbOutput, ULONG cbOutput, ULONG* pcbResult, ULONG dwFlags);
NTSTATUS DgbBCryptCreateHash(BCRYPT_ALG_HANDLE hAlgorithm, BCRYPT_HASH_HANDLE* phHash, PUCHAR pbHashObject, ULONG cbHashObject, PUCHAR pbSecret, ULONG cbSecret, ULONG dwFlags);
NTSTATUS DgbBCryptHashData(BCRYPT_HASH_HANDLE hHash, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags);
NTSTATUS DgbBCryptFinishHash(BCRYPT_HASH_HANDLE hHash, PUCHAR pbOutput, ULONG cbOutput, ULONG dwFlags);
NTSTATUS DgbBCryptDestroyHash(BCRYPT_HASH_HANDLE hHash);

//LSA wrappers
NTSTATUS DgbLsaConnectUntrusted(PHANDLE LsaHandle);
NTSTATUS DgbLsaLookupAuthenticationPackage(HANDLE LsaHandle, PLSA_STRING PackageName, PULONG AuthenticationPackage);
NTSTATUS DgbLsaCallAuthenticationPackage(HANDLE LsaHandle, ULONG AuthenticationPackage, PVOID ProtocolSubmitBuffer, ULONG SubmitBufferLength, PVOID* ProtocolReturnBuffer, PULONG ReturnBufferLength, PNTSTATUS ProtocolStatus);
NTSTATUS DgbLsaFreeReturnBuffer(PVOID Buffer);
NTSTATUS DgbLsaDeregisterLogonProcess(HANDLE LsaHandle);

//LSA session enumeration wrappers (triage mode)
NTSTATUS DgbLsaEnumerateLogonSessions(PULONG LogonSessionCount, PLUID* LogonSessionList);
NTSTATUS DgbLsaGetLogonSessionData(PLUID LogonId, PSECURITY_LOGON_SESSION_DATA* ppLogonSessionData);

//random bytes (BCryptGenRandom, with weak tickcount fallback)
BOOL DgbGenRandom(uint8_t* out, uint32_t len);

#endif 
