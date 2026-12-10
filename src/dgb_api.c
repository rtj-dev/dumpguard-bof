//dgb_api.c - api resolution stuff
#include "dgb_api.h"

#ifdef BOF
#include "beacon.h"
#endif

//global api context
DGB_API_CONTEXT g_api = {0};

//get module handle or load it
static HMODULE DgbGetModule(const char* name) {
#ifdef BOF
    HMODULE h = GetModuleHandleA(name);
    if (!h) h = LoadLibraryA(name);
    return h;
#else
    HMODULE h = GetModuleHandleA(name);
    if (!h) h = LoadLibraryA(name);
    return h;
#endif
}

//init all apis
BOOL DgbApiInit(void) {
    DGB_DBG("[DGB] api init: bInitialized=%d", g_api.bInitialized);

    //bof mode globals may not be zero-init, always reinit
#ifdef BOF
    //force reinit in bof
    MSVCRT$memset(&g_api, 0, sizeof(g_api));
#else
    if (g_api.bInitialized) return TRUE;
#endif

    DGB_DBG("[DGB] api init: resolving subsystems");

    //init subsystems
    if (!DgbApiInitSspi()) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] SSPI initialisation failed");
        return FALSE;
    }

    if (!DgbApiInitCryptdll()) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] cryptdll initialisation failed\n");
        return FALSE;
    }

    if (!DgbApiInitLsa()) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] LSA initialisation failed\n");
        return FALSE;
    }

    //bcrypt, winsock, wldap32 and netapi32 optional, dont fail
    DgbApiInitBCrypt();
    DgbApiInitWinsock();
    DgbApiInitWldap32();
    DgbApiInitNetapi32();
    DgbApiInitRpcrt4();
    DgbApiInitCrypt32();

    //kernel32 funcs
    HMODULE hKernel32 = DgbGetModule("kernel32.dll");
    if (hKernel32) {
        g_api.pGetSystemTime = (void (WINAPI*)(LPSYSTEMTIME))
            GetProcAddress(hKernel32, "GetSystemTime");
        g_api.pGetEnvironmentVariableW = (DWORD (WINAPI*)(LPCWSTR, LPWSTR, DWORD))
            GetProcAddress(hKernel32, "GetEnvironmentVariableW");
        g_api.pGetTickCount = (DWORD (WINAPI*)(void))
            GetProcAddress(hKernel32, "GetTickCount");
        g_api.pSystemTimeToFileTime = (BOOL (WINAPI*)(const SYSTEMTIME*, LPFILETIME))
            GetProcAddress(hKernel32, "SystemTimeToFileTime");
        g_api.pFileTimeToSystemTime = (BOOL (WINAPI*)(const FILETIME*, LPSYSTEMTIME))
            GetProcAddress(hKernel32, "FileTimeToSystemTime");
    }

    //advapi32 funcs (process identity for hash output prefix, token queries for triage)
    g_api.hAdvapi32 = DgbGetModule("advapi32.dll");
    if (g_api.hAdvapi32) {
        g_api.pGetUserNameW = (PFN_GetUserNameW)
            GetProcAddress(g_api.hAdvapi32, "GetUserNameW");
        g_api.pOpenProcessToken = (BOOL (WINAPI*)(HANDLE, DWORD, PHANDLE))
            GetProcAddress(g_api.hAdvapi32, "OpenProcessToken");
        g_api.pGetTokenInformation = (BOOL (WINAPI*)(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD))
            GetProcAddress(g_api.hAdvapi32, "GetTokenInformation");
        g_api.pImpersonateLoggedOnUser = (BOOL (WINAPI*)(HANDLE))
            GetProcAddress(g_api.hAdvapi32, "ImpersonateLoggedOnUser");
        g_api.pRevertToSelf = (BOOL (WINAPI*)(void))
            GetProcAddress(g_api.hAdvapi32, "RevertToSelf");
        g_api.pLookupAccountSidW = (BOOL (WINAPI*)(LPCWSTR, PSID, LPWSTR, LPDWORD, LPWSTR, LPDWORD, PSID_NAME_USE))
            GetProcAddress(g_api.hAdvapi32, "LookupAccountSidW");
    }

    g_api.bInitialized = TRUE;
    return TRUE;
}

void DgbApiCleanup(void) {
    if (g_api.bWsaStarted && g_api.pWSACleanup) {
        g_api.pWSACleanup();
        g_api.bWsaStarted = FALSE;
    }

    //dont unload system dlls in bof, just clear context
    g_api.bInitialized = FALSE;
}

//sspi init
BOOL DgbApiInitSspi(void) {
    DGB_DBG("[DGB] sspi init: begin (g_api=%p)", &g_api);

    //try secur32 first, then sspicli
    g_api.hSecur32 = DgbGetModule("secur32.dll");
    DGB_DBG("[DGB] sspi: secur32=%p", g_api.hSecur32);

    if (!g_api.hSecur32) {
        g_api.hSspiCli = DgbGetModule("sspicli.dll");
        DGB_DBG("[DGB] sspi: sspicli=%p", g_api.hSspiCli);
        if (!g_api.hSspiCli) return FALSE;
    }

    HMODULE hMod = g_api.hSecur32 ? g_api.hSecur32 : g_api.hSspiCli;
    DGB_DBG("[DGB] sspi: selected module=%p", hMod);

    g_api.pAcquireCredentialsHandleW = (PFN_AcquireCredentialsHandleW)
        GetProcAddress(hMod, "AcquireCredentialsHandleW");
    DGB_DBG("[DGB] sspi: AcquireCredentialsHandleW resolved at %p", g_api.pAcquireCredentialsHandleW);

    g_api.pInitializeSecurityContextW = (PFN_InitializeSecurityContextW)
        GetProcAddress(hMod, "InitializeSecurityContextW");
    g_api.pAcceptSecurityContext = (PFN_AcceptSecurityContext)
        GetProcAddress(hMod, "AcceptSecurityContext");
    g_api.pFreeContextBuffer = (PFN_FreeContextBuffer)
        GetProcAddress(hMod, "FreeContextBuffer");
    g_api.pDeleteSecurityContext = (PFN_DeleteSecurityContext)
        GetProcAddress(hMod, "DeleteSecurityContext");
    g_api.pFreeCredentialsHandle = (PFN_FreeCredentialsHandle)
        GetProcAddress(hMod, "FreeCredentialsHandle");
    g_api.pQueryContextAttributesW = (PFN_QueryContextAttributesW)
        GetProcAddress(hMod, "QueryContextAttributesW");
    g_api.pCompleteAuthToken = (PFN_CompleteAuthToken)
        GetProcAddress(hMod, "CompleteAuthToken");
    g_api.pGetUserNameExW = (PFN_GetUserNameExW)
        GetProcAddress(hMod, "GetUserNameExW");

    //minimum required funcs
    if (!g_api.pAcquireCredentialsHandleW ||
        !g_api.pInitializeSecurityContextW ||
        !g_api.pFreeContextBuffer) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] could not resolve the SSPI exports");
        return FALSE;
    }

    DGB_DBG("[DGB] sspi ready");
    return TRUE;
}

//cryptdll init
BOOL DgbApiInitCryptdll(void) {
    g_api.hCryptdll = DgbGetModule("cryptdll.dll");
    if (!g_api.hCryptdll) return FALSE;

    g_api.pCDLocateCSystem = (PFN_CD_LOCATE_CSYSTEM)
        GetProcAddress(g_api.hCryptdll, "CDLocateCSystem");
    g_api.pCDLocateCheckSum = (PFN_CD_LOCATE_CHECKSUM)
        GetProcAddress(g_api.hCryptdll, "CDLocateCheckSum");

    if (!g_api.pCDLocateCSystem || !g_api.pCDLocateCheckSum) {
        return FALSE;
    }

    return TRUE;
}

//bcrypt init
BOOL DgbApiInitBCrypt(void) {
    g_api.hBCrypt = DgbGetModule("bcrypt.dll");
    if (!g_api.hBCrypt) return FALSE;

    g_api.pBCryptOpenAlgorithmProvider = (PFN_BCryptOpenAlgorithmProvider)
        GetProcAddress(g_api.hBCrypt, "BCryptOpenAlgorithmProvider");
    g_api.pBCryptCloseAlgorithmProvider = (PFN_BCryptCloseAlgorithmProvider)
        GetProcAddress(g_api.hBCrypt, "BCryptCloseAlgorithmProvider");
    g_api.pBCryptGetProperty = (PFN_BCryptGetProperty)
        GetProcAddress(g_api.hBCrypt, "BCryptGetProperty");
    g_api.pBCryptCreateHash = (PFN_BCryptCreateHash)
        GetProcAddress(g_api.hBCrypt, "BCryptCreateHash");
    g_api.pBCryptHashData = (PFN_BCryptHashData)
        GetProcAddress(g_api.hBCrypt, "BCryptHashData");
    g_api.pBCryptFinishHash = (PFN_BCryptFinishHash)
        GetProcAddress(g_api.hBCrypt, "BCryptFinishHash");
    g_api.pBCryptDestroyHash = (PFN_BCryptDestroyHash)
        GetProcAddress(g_api.hBCrypt, "BCryptDestroyHash");
    g_api.pBCryptGenerateSymmetricKey = (PFN_BCryptGenerateSymmetricKey)
        GetProcAddress(g_api.hBCrypt, "BCryptGenerateSymmetricKey");
    g_api.pBCryptEncrypt = (PFN_BCryptEncrypt)
        GetProcAddress(g_api.hBCrypt, "BCryptEncrypt");
    g_api.pBCryptDecrypt = (PFN_BCryptDecrypt)
        GetProcAddress(g_api.hBCrypt, "BCryptDecrypt");
    g_api.pBCryptDestroyKey = (PFN_BCryptDestroyKey)
        GetProcAddress(g_api.hBCrypt, "BCryptDestroyKey");
    g_api.pBCryptSetProperty = (PFN_BCryptSetProperty)
        GetProcAddress(g_api.hBCrypt, "BCryptSetProperty");
    g_api.pBCryptGenRandom = (PFN_BCryptGenRandom)
        GetProcAddress(g_api.hBCrypt, "BCryptGenRandom");

    return g_api.pBCryptOpenAlgorithmProvider != NULL;
}

//winsock init
BOOL DgbApiInitWinsock(void) {
    g_api.hWs2_32 = DgbGetModule("ws2_32.dll");
    if (!g_api.hWs2_32) return FALSE;

    g_api.pWSAStartup = (PFN_WSAStartup)GetProcAddress(g_api.hWs2_32, "WSAStartup");
    g_api.pWSACleanup = (PFN_WSACleanup)GetProcAddress(g_api.hWs2_32, "WSACleanup");
    g_api.pSocket = (PFN_socket)GetProcAddress(g_api.hWs2_32, "socket");
    g_api.pConnect = (PFN_connect)GetProcAddress(g_api.hWs2_32, "connect");
    g_api.pSend = (PFN_send)GetProcAddress(g_api.hWs2_32, "send");
    g_api.pRecv = (PFN_recv)GetProcAddress(g_api.hWs2_32, "recv");
    g_api.pClosesocket = (PFN_closesocket)GetProcAddress(g_api.hWs2_32, "closesocket");
    g_api.pGethostbyname = (PFN_gethostbyname)GetProcAddress(g_api.hWs2_32, "gethostbyname");
    g_api.pHtons = (PFN_htons)GetProcAddress(g_api.hWs2_32, "htons");
    g_api.pHtonl = (PFN_htonl)GetProcAddress(g_api.hWs2_32, "htonl");
    g_api.pNtohs = (PFN_ntohs)GetProcAddress(g_api.hWs2_32, "ntohs");
    g_api.pNtohl = (PFN_ntohl)GetProcAddress(g_api.hWs2_32, "ntohl");
    g_api.pSelect = (PFN_select)GetProcAddress(g_api.hWs2_32, "select");
    g_api.pIoctlsocket = (PFN_ioctlsocket)GetProcAddress(g_api.hWs2_32, "ioctlsocket");
    g_api.pSetsockopt = (PFN_setsockopt)GetProcAddress(g_api.hWs2_32, "setsockopt");

    if (!g_api.pWSAStartup || !g_api.pSocket) return FALSE;

    //init winsock
    WSADATA wsaData;
    if (g_api.pWSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        return FALSE;
    }
    g_api.bWsaStarted = TRUE;

    return TRUE;
}

//lsa init
BOOL DgbApiInitLsa(void) {
    g_api.hNtdll = DgbGetModule("ntdll.dll");
    if (!g_api.hNtdll) return FALSE;

    //try secur32 first for lsa funcs
    HMODULE hLsa = g_api.hSecur32;
    if (!hLsa) hLsa = DgbGetModule("secur32.dll");

    if (hLsa) {
        g_api.pLsaConnectUntrusted = (NTSTATUS (NTAPI*)(PHANDLE))
            GetProcAddress(hLsa, "LsaConnectUntrusted");
        g_api.pLsaLookupAuthenticationPackage = (NTSTATUS (NTAPI*)(HANDLE, PLSA_STRING, PULONG))
            GetProcAddress(hLsa, "LsaLookupAuthenticationPackage");
        g_api.pLsaCallAuthenticationPackage = (NTSTATUS (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PVOID*, PULONG, PNTSTATUS))
            GetProcAddress(hLsa, "LsaCallAuthenticationPackage");
        g_api.pLsaFreeReturnBuffer = (NTSTATUS (NTAPI*)(PVOID))
            GetProcAddress(hLsa, "LsaFreeReturnBuffer");
        g_api.pLsaDeregisterLogonProcess = (NTSTATUS (NTAPI*)(HANDLE))
            GetProcAddress(hLsa, "LsaDeregisterLogonProcess");
        g_api.pLsaEnumerateLogonSessions = (NTSTATUS (NTAPI*)(PULONG, PLUID*))
            GetProcAddress(hLsa, "LsaEnumerateLogonSessions");
        g_api.pLsaGetLogonSessionData = (NTSTATUS (NTAPI*)(PLUID, PSECURITY_LOGON_SESSION_DATA*))
            GetProcAddress(hLsa, "LsaGetLogonSessionData");
    }

    if (!g_api.pLsaConnectUntrusted || !g_api.pLsaCallAuthenticationPackage) {
        return FALSE;
    }

    return TRUE;
}

//wldap32 init (addcomputer mode - LDAPS machine account creation)
BOOL DgbApiInitWldap32(void) {
    g_api.hWldap32 = DgbGetModule("wldap32.dll");
    if (!g_api.hWldap32) return FALSE;

    g_api.pLdapSslInit = (PFN_ldap_sslinitW)
        GetProcAddress(g_api.hWldap32, "ldap_sslinitW");
    g_api.pLdapInit = (PFN_ldap_initW)
        GetProcAddress(g_api.hWldap32, "ldap_initW");
    g_api.pLdapSetOption = (PFN_ldap_set_optionW)
        GetProcAddress(g_api.hWldap32, "ldap_set_optionW");
    g_api.pLdapSaslBindS = (PFN_ldap_sasl_bind_sW)
        GetProcAddress(g_api.hWldap32, "ldap_sasl_bind_sW");
    g_api.pLdapBindS = (PFN_ldap_bind_sW)
        GetProcAddress(g_api.hWldap32, "ldap_bind_sW");
    g_api.pLdapAddS = (PFN_ldap_add_sW)
        GetProcAddress(g_api.hWldap32, "ldap_add_sW");
    g_api.pLdapModifyS = (PFN_ldap_modify_sW)
        GetProcAddress(g_api.hWldap32, "ldap_modify_sW");
    g_api.pLdapDeleteS = (PFN_ldap_delete_sW)
        GetProcAddress(g_api.hWldap32, "ldap_delete_sW");
    g_api.pLdapUnbind = (PFN_ldap_unbind)
        GetProcAddress(g_api.hWldap32, "ldap_unbind");
    g_api.pLdapGetOption = (PFN_ldap_get_optionW)
        GetProcAddress(g_api.hWldap32, "ldap_get_optionW");
    g_api.pLdapMemFree = (PFN_ldap_memfreeW)
        GetProcAddress(g_api.hWldap32, "ldap_memfreeW");
    g_api.pLdapGetLastError = (PFN_LdapGetLastError)
        GetProcAddress(g_api.hWldap32, "LdapGetLastError");
    g_api.pLdapSearchS = (PFN_ldap_search_sW)
        GetProcAddress(g_api.hWldap32, "ldap_search_sW");
    g_api.pLdapFirstEntry = (PFN_ldap_first_entry)
        GetProcAddress(g_api.hWldap32, "ldap_first_entry");
    g_api.pLdapNextEntry = (PFN_ldap_next_entry)
        GetProcAddress(g_api.hWldap32, "ldap_next_entry");
    g_api.pLdapCountEntries = (PFN_ldap_count_entries)
        GetProcAddress(g_api.hWldap32, "ldap_count_entries");
    g_api.pLdapGetDn = (PFN_ldap_get_dnW)
        GetProcAddress(g_api.hWldap32, "ldap_get_dnW");
    g_api.pLdapGetValues = (PFN_ldap_get_valuesW)
        GetProcAddress(g_api.hWldap32, "ldap_get_valuesW");
    g_api.pLdapValueFree = (PFN_ldap_value_freeW)
        GetProcAddress(g_api.hWldap32, "ldap_value_freeW");
    g_api.pLdapMsgfree = (PFN_ldap_msgfree)
        GetProcAddress(g_api.hWldap32, "ldap_msgfree");

    return g_api.pLdapSslInit && g_api.pLdapInit && g_api.pLdapSetOption &&
           g_api.pLdapSaslBindS && g_api.pLdapBindS && g_api.pLdapAddS &&
           g_api.pLdapModifyS && g_api.pLdapDeleteS && g_api.pLdapUnbind;
}

//netapi32 init (DC locator for addcomputer mode)
BOOL DgbApiInitNetapi32(void) {
    g_api.hNetapi32 = DgbGetModule("netapi32.dll");
    if (!g_api.hNetapi32) return FALSE;

    g_api.pDsGetDcName = (PFN_DsGetDcNameW)
        GetProcAddress(g_api.hNetapi32, "DsGetDcNameW");
    g_api.pNetApiBufferFree = (PFN_NetApiBufferFree)
        GetProcAddress(g_api.hNetapi32, "NetApiBufferFree");

    return g_api.pDsGetDcName && g_api.pNetApiBufferFree;
}

//rpcrt4 init (message pickling for ntlmv2)
BOOL DgbApiInitRpcrt4(void) {
    g_api.hRpcrt4 = DgbGetModule("rpcrt4.dll");
    if (!g_api.hRpcrt4) return FALSE;

    g_api.pMesEncodeDynBufferHandleCreate = (PFN_MesEncodeDynBufferHandleCreate)
        GetProcAddress(g_api.hRpcrt4, "MesEncodeDynBufferHandleCreate");
    g_api.pMesBufferHandleReset = (PFN_MesBufferHandleReset)
        GetProcAddress(g_api.hRpcrt4, "MesBufferHandleReset");
    g_api.pMesHandleFree = (PFN_MesHandleFree)
        GetProcAddress(g_api.hRpcrt4, "MesHandleFree");
    g_api.pNdrMesTypeAlignSize3 = (PFN_NdrMesTypeAlignSize3)
        GetProcAddress(g_api.hRpcrt4, "NdrMesTypeAlignSize3");
    g_api.pNdrMesTypeEncode3 = (PFN_NdrMesTypeEncode3)
        GetProcAddress(g_api.hRpcrt4, "NdrMesTypeEncode3");
    g_api.pNdrMesTypeDecode3 = (PFN_NdrMesTypeDecode3)
        GetProcAddress(g_api.hRpcrt4, "NdrMesTypeDecode3");

    return g_api.pMesEncodeDynBufferHandleCreate && g_api.pMesBufferHandleReset &&
           g_api.pMesHandleFree && g_api.pNdrMesTypeAlignSize3 &&
           g_api.pNdrMesTypeEncode3 && g_api.pNdrMesTypeDecode3;
}

//crypt32 init (runtime self-signed cert generation)
BOOL DgbApiInitCrypt32(void) {
    g_api.hCrypt32 = DgbGetModule("crypt32.dll");
    if (!g_api.hCrypt32) return FALSE;

    g_api.pCertCreateSelfSignCertificate = (PFN_CertCreateSelfSignCertificate)
        GetProcAddress(g_api.hCrypt32, "CertCreateSelfSignCertificate");
    g_api.pCertStrToNameW = (PFN_CertStrToNameW)
        GetProcAddress(g_api.hCrypt32, "CertStrToNameW");

    return g_api.pCertCreateSelfSignCertificate && g_api.pCertStrToNameW;
}

//msasn1 init 
BOOL DgbApiInitMsasn1(void) {
    g_api.hMsasn1 = DgbGetModule("msasn1.dll");
    if (!g_api.hMsasn1) return FALSE;

    g_api.pASN1_CreateModule = GetProcAddress(g_api.hMsasn1, "ASN1_CreateModule");
    g_api.pASN1_CloseModule = GetProcAddress(g_api.hMsasn1, "ASN1_CloseModule");
    g_api.pASN1_CreateEncoder = GetProcAddress(g_api.hMsasn1, "ASN1_CreateEncoder");
    g_api.pASN1_Encode = GetProcAddress(g_api.hMsasn1, "ASN1_Encode");
    g_api.pASN1_CloseEncoder = GetProcAddress(g_api.hMsasn1, "ASN1_CloseEncoder");
    g_api.pASN1_CreateDecoder = GetProcAddress(g_api.hMsasn1, "ASN1_CreateDecoder");
    g_api.pASN1_Decode = GetProcAddress(g_api.hMsasn1, "ASN1_Decode");
    g_api.pASN1_CloseDecoder = GetProcAddress(g_api.hMsasn1, "ASN1_CloseDecoder");
    g_api.pASN1_FreeEncoded = GetProcAddress(g_api.hMsasn1, "ASN1_FreeEncoded");
    g_api.pASN1_FreeDecoded = GetProcAddress(g_api.hMsasn1, "ASN1_FreeDecoded");

    return g_api.pASN1_CreateModule != NULL;
}

//sspi wrappers
SECURITY_STATUS DgbAcquireCredentialsHandleW(
    LPWSTR pszPrincipal,
    LPWSTR pszPackage,
    ULONG fCredentialUse,
    PLUID pLogonId,
    PVOID pAuthData,
    SEC_GET_KEY_FN pGetKeyFn,
    PVOID pvGetKeyArgument,
    PCredHandle phCredential,
    PTimeStamp ptsExpiry)
{
    if (!g_api.pAcquireCredentialsHandleW) return SEC_E_UNSUPPORTED_FUNCTION;
    return g_api.pAcquireCredentialsHandleW(
        pszPrincipal, pszPackage, fCredentialUse, pLogonId,
        pAuthData, pGetKeyFn, pvGetKeyArgument, phCredential, ptsExpiry);
}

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
    PTimeStamp ptsExpiry)
{
    if (!g_api.pInitializeSecurityContextW) return SEC_E_UNSUPPORTED_FUNCTION;
    return g_api.pInitializeSecurityContextW(
        phCredential, phContext, pszTargetName, fContextReq,
        Reserved1, TargetDataRep, pInput, Reserved2,
        phNewContext, pOutput, pfContextAttr, ptsExpiry);
}

SECURITY_STATUS DgbFreeContextBuffer(PVOID pvContextBuffer) {
    if (!g_api.pFreeContextBuffer) return SEC_E_UNSUPPORTED_FUNCTION;
    return g_api.pFreeContextBuffer(pvContextBuffer);
}

SECURITY_STATUS DgbDeleteSecurityContext(PCtxtHandle phContext) {
    if (!g_api.pDeleteSecurityContext) return SEC_E_UNSUPPORTED_FUNCTION;
    return g_api.pDeleteSecurityContext(phContext);
}

SECURITY_STATUS DgbFreeCredentialsHandle(PCredHandle phCredential) {
    if (!g_api.pFreeCredentialsHandle) return SEC_E_UNSUPPORTED_FUNCTION;
    return g_api.pFreeCredentialsHandle(phCredential);
}

//cryptdll wrappers
NTSTATUS DgbCDLocateCSystem(int32_t etype, KERB_ECRYPT** ppCSystem) {
    if (!g_api.pCDLocateCSystem) return STATUS_NOT_SUPPORTED;
    return g_api.pCDLocateCSystem(etype, ppCSystem);
}

NTSTATUS DgbCDLocateCheckSum(int32_t ctype, KERB_CHECKSUM_ENGINE** ppCheckSum) {
    if (!g_api.pCDLocateCheckSum) return STATUS_NOT_SUPPORTED;
    return g_api.pCDLocateCheckSum(ctype, ppCheckSum);
}

//lsa wrappers
NTSTATUS DgbLsaConnectUntrusted(PHANDLE LsaHandle) {
    if (!g_api.pLsaConnectUntrusted) return STATUS_NOT_SUPPORTED;
    return g_api.pLsaConnectUntrusted(LsaHandle);
}

NTSTATUS DgbLsaLookupAuthenticationPackage(HANDLE LsaHandle, PLSA_STRING PackageName, PULONG AuthenticationPackage) {
    if (!g_api.pLsaLookupAuthenticationPackage) return STATUS_NOT_SUPPORTED;
    return g_api.pLsaLookupAuthenticationPackage(LsaHandle, PackageName, AuthenticationPackage);
}

NTSTATUS DgbLsaCallAuthenticationPackage(
    HANDLE LsaHandle,
    ULONG AuthenticationPackage,
    PVOID ProtocolSubmitBuffer,
    ULONG SubmitBufferLength,
    PVOID* ProtocolReturnBuffer,
    PULONG ReturnBufferLength,
    PNTSTATUS ProtocolStatus)
{
    if (!g_api.pLsaCallAuthenticationPackage) return STATUS_NOT_SUPPORTED;
    return g_api.pLsaCallAuthenticationPackage(
        LsaHandle, AuthenticationPackage, ProtocolSubmitBuffer,
        SubmitBufferLength, ProtocolReturnBuffer, ReturnBufferLength, ProtocolStatus);
}

NTSTATUS DgbLsaFreeReturnBuffer(PVOID Buffer) {
    if (!g_api.pLsaFreeReturnBuffer) return STATUS_NOT_SUPPORTED;
    return g_api.pLsaFreeReturnBuffer(Buffer);
}

NTSTATUS DgbLsaDeregisterLogonProcess(HANDLE LsaHandle) {
    if (!g_api.pLsaDeregisterLogonProcess) return STATUS_NOT_SUPPORTED;
    return g_api.pLsaDeregisterLogonProcess(LsaHandle);
}

NTSTATUS DgbLsaEnumerateLogonSessions(PULONG LogonSessionCount, PLUID* LogonSessionList) {
    if (!g_api.pLsaEnumerateLogonSessions) return STATUS_NOT_SUPPORTED;
    return g_api.pLsaEnumerateLogonSessions(LogonSessionCount, LogonSessionList);
}

NTSTATUS DgbLsaGetLogonSessionData(PLUID LogonId, PSECURITY_LOGON_SESSION_DATA* ppLogonSessionData) {
    if (!g_api.pLsaGetLogonSessionData) return STATUS_NOT_SUPPORTED;
    return g_api.pLsaGetLogonSessionData(LogonId, ppLogonSessionData);
}

//random bytes (BCryptGenRandom). no weak fallback: every consumer is crypto
//material (keys, confounders, challenges), so an RNG failure must fail the
//call loudly instead of emitting tickcount-derived bytes on the wire
BOOL DgbGenRandom(uint8_t* out, uint32_t len) {
    if (!out || len == 0) return FALSE;

    if (g_api.pBCryptGenRandom) {
        NTSTATUS st = g_api.pBCryptGenRandom(NULL, out, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (st >= 0) return TRUE;
    }

    return FALSE;
}

//bcrypt wrappers
NTSTATUS DgbBCryptOpenAlgorithmProvider(
    BCRYPT_ALG_HANDLE* phAlgorithm,
    LPCWSTR pszAlgId,
    LPCWSTR pszImplementation,
    ULONG dwFlags)
{
    if (!g_api.pBCryptOpenAlgorithmProvider) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptOpenAlgorithmProvider(phAlgorithm, pszAlgId, pszImplementation, dwFlags);
}

NTSTATUS DgbBCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE hAlgorithm, ULONG dwFlags) {
    if (!g_api.pBCryptCloseAlgorithmProvider) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptCloseAlgorithmProvider(hAlgorithm, dwFlags);
}

NTSTATUS DgbBCryptGetProperty(
    BCRYPT_HANDLE hObject,
    LPCWSTR pszProperty,
    PUCHAR pbOutput,
    ULONG cbOutput,
    ULONG* pcbResult,
    ULONG dwFlags)
{
    if (!g_api.pBCryptGetProperty) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptGetProperty(hObject, pszProperty, pbOutput, cbOutput, pcbResult, dwFlags);
}

NTSTATUS DgbBCryptCreateHash(
    BCRYPT_ALG_HANDLE hAlgorithm,
    BCRYPT_HASH_HANDLE* phHash,
    PUCHAR pbHashObject,
    ULONG cbHashObject,
    PUCHAR pbSecret,
    ULONG cbSecret,
    ULONG dwFlags)
{
    if (!g_api.pBCryptCreateHash) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptCreateHash(hAlgorithm, phHash, pbHashObject, cbHashObject, pbSecret, cbSecret, dwFlags);
}

NTSTATUS DgbBCryptHashData(BCRYPT_HASH_HANDLE hHash, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags) {
    if (!g_api.pBCryptHashData) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptHashData(hHash, pbInput, cbInput, dwFlags);
}

NTSTATUS DgbBCryptFinishHash(BCRYPT_HASH_HANDLE hHash, PUCHAR pbOutput, ULONG cbOutput, ULONG dwFlags) {
    if (!g_api.pBCryptFinishHash) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptFinishHash(hHash, pbOutput, cbOutput, dwFlags);
}

NTSTATUS DgbBCryptDestroyHash(BCRYPT_HASH_HANDLE hHash) {
    if (!g_api.pBCryptDestroyHash) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptDestroyHash(hHash);
}
