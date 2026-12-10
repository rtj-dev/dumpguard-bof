//dgb_triage.c - kerberos ticket cache triage listing mode for bof
//enumerates logon sessions (SeTcbPrivilege) or the caller's own session,
//then lists kerberos ticket caches via LsaCallAuthenticationPackage.
//pure cache query - no credential material touched, works with credential guard on.


#include "beacon.h"
#include "dgb_triage.h"
#include "dgb_api.h"



//session record kept between the sessions table and the tickets pass

typedef struct _DG_TRIAGE_SESSION {
    LUID luid;
    BOOL hasData;
    wchar_t user[160];  //DOMAIN\user, empty when no session data
} DGB_TRIAGE_SESSION;

//sanity cap on enumerated sessions
#define DGB_TRIAGE_MAX_SESSIONS 1024


//string helpers

static void copy_ustr(const UNICODE_STRING* us, wchar_t* out, uint32_t cap)
{
    if (!out || !cap) return;
    out[0] = 0;
    if (!us || !us->Buffer) return;
    uint32_t n = us->Length / sizeof(wchar_t);
    if (n > cap - 1) n = cap - 1;
    uint32_t i;
    for (i = 0; i < n; i++) out[i] = us->Buffer[i];
    out[i] = 0;
}

static void wjoin(wchar_t* out, uint32_t cap, const wchar_t* a, const wchar_t* b)
{
    if (!out || !cap) return;
    uint32_t pos = 0;
    if (a) {
        for (uint32_t i = 0; a[i] && pos < cap - 1; i++) out[pos++] = a[i];
    }
    if (pos < cap - 1) out[pos++] = L'\\';
    if (b) {
        for (uint32_t i = 0; b[i] && pos < cap - 1; i++) out[pos++] = b[i];
    }
    out[pos] = 0;
}

static void astr_append(char* out, uint32_t cap, const char* s)
{
    if (!out || !cap || !s) return;
    uint32_t len = 0;
    while (len < cap && out[len]) len++;
    uint32_t i = 0;
    while (len < cap - 1 && s[i]) out[len++] = s[i++];
    out[len] = 0;
}


//formatting helpers

static void fmt_luid(LUID luid, char* out, uint32_t cap)
{
    MSVCRT$sprintf(out, "0x%x:0x%x", (unsigned)luid.HighPart, (unsigned)luid.LowPart);
    (void)cap;
}

static void fmt_filetime_utc(LARGE_INTEGER ft, char* out, uint32_t cap)
{
    if (!out || !cap) return;
    out[0] = 0;

    if (ft.QuadPart == 0 || ft.QuadPart == 0x7FFFFFFFFFFFFFFFLL) {
        astr_append(out, cap, "-");
        return;
    }

    if (!g_api.pFileTimeToSystemTime) {
        MSVCRT$sprintf(out, "0x%08X%08X", (unsigned)ft.HighPart, (unsigned)ft.LowPart);
        return;
    }

    FILETIME f;
    f.dwLowDateTime = (DWORD)ft.LowPart;
    f.dwHighDateTime = (DWORD)ft.HighPart;

    SYSTEMTIME st;
    MSVCRT$memset(&st, 0, sizeof(st));
    if (!g_api.pFileTimeToSystemTime(&f, &st)) {
        MSVCRT$sprintf(out, "0x%08X%08X", (unsigned)ft.HighPart, (unsigned)ft.LowPart);
        return;
    }

    MSVCRT$sprintf(out, "%04d-%02d-%02d %02d:%02d:%02d",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
}

static const char* logon_type_str(ULONG t)
{
    switch (t) {
    case 2:  return "Interactive";
    case 3:  return "Network";
    case 4:  return "Batch";
    case 5:  return "Service";
    case 7:  return "Unlock";
    case 8:  return "NetworkCleartext";
    case 9:  return "NewCredentials";
    case 10: return "RemoteInteractive";
    case 11: return "CachedInteractive";
    case 12: return "CachedRemoteInteractive";
    case 13: return "CachedUnlock";
    default: return "Unknown";
    }
}

static const char* etype_str(LONG etype)
{
    switch (etype) {
    case 17: return "AES128";
    case 18: return "AES256";
    case 23: return "RC4-HMAC";
    case 24: return "RC4-HMAC-EXP";
    case 3:  return "DES-MD5";
    case 1:  return "DES-CRC32";
    default: return "?";
    }
}

//compact flag tokens to keep table rows short
static void decode_ticket_flags(ULONG flags, char* out, uint32_t cap)
{
    static const struct { ULONG bit; const char* name; } flagMap[] = {
        { KERB_TICKET_FLAGS_forwardable,       "fwd" },
        { KERB_TICKET_FLAGS_forwarded,         "fwded" },
        { KERB_TICKET_FLAGS_proxiable,         "prox" },
        { KERB_TICKET_FLAGS_proxy,             "proxy" },
        { KERB_TICKET_FLAGS_may_postdate,      "maypost" },
        { KERB_TICKET_FLAGS_postdated,         "postdated" },
        { KERB_TICKET_FLAGS_invalid,           "invalid" },
        { KERB_TICKET_FLAGS_renewable,         "renew" },
        { KERB_TICKET_FLAGS_initial,           "initial" },
        { KERB_TICKET_FLAGS_pre_authent,       "preauth" },
        { KERB_TICKET_FLAGS_hw_authent,        "hwauth" },
        { KERB_TICKET_FLAGS_ok_as_delegate,    "delegate" },
        { KERB_TICKET_FLAGS_name_canonicalize, "namecanon" },
    };

    out[0] = 0;
    for (uint32_t i = 0; i < sizeof(flagMap) / sizeof(flagMap[0]); i++) {
        if (flags & flagMap[i].bit) {
            if (out[0]) astr_append(out, cap, " ");
            astr_append(out, cap, flagMap[i].name);
        }
    }
    if (!out[0]) astr_append(out, cap, "(none)");
}


//query and print the kerberos ticket cache for one logon session
//returns tickets found; failures are printed inline with both status codes.
//legacy=TRUE uses KerbQueryTicketCacheMessage with a zeroed LogonId
//(current session, no SeTcb needed); the legacy response has no client
//fields, so the caller's own user name is printed for the client side.

static uint32_t triage_print_tickets(HANDLE lsa, ULONG pkgId, LUID luid, BOOL legacy, const wchar_t* clientName, DGB_OUT_ACC* acc)
{
    uint32_t found = 0;

    KERB_QUERY_TKT_CACHE_REQUEST req;
    MSVCRT$memset(&req, 0, sizeof(req));
    req.MessageType = legacy ? KerbQueryTicketCacheMessage : KerbQueryTicketCacheExMessage;
    if (!legacy) req.LogonId = luid;  //legacy needs LogonId={0,0} (memset above)

    PVOID retBuf = NULL;
    ULONG retLen = 0;
    NTSTATUS protoStatus = 0;

    NTSTATUS st = DgbLsaCallAuthenticationPackage(
        lsa, pkgId, &req, (ULONG)sizeof(req),
        &retBuf, &retLen, &protoStatus);

    DGB_DBG("[DGB] triage: LsaCallAuthenticationPackage legacy=%d status=0x%08X package-status=0x%08X out-len=%u",
        legacy, (unsigned)st, (unsigned)protoStatus, retLen);

    //kerberos package errors come back in ProtocolStatus even when the
    //lsa call itself succeeds - check BOTH
    if (st < 0 || protoStatus < 0 || !retBuf ||
        retLen < sizeof(KERB_PROTOCOL_MESSAGE_TYPE) + sizeof(ULONG)) {
        DgbOutAccPrintf(acc, "[DGB]   <ticket cache query unsuccessful: status=0x%08x package=0x%08x>\n",
            (unsigned)st, (unsigned)protoStatus);
        if (retBuf) DgbLsaFreeReturnBuffer(retBuf);
        return 0;
    }

    //response header is MessageType + CountOfTickets (8 bytes) in both variants;
    //entries are KERB_TICKET_CACHE_INFO (72 bytes, legacy) or
    //KERB_TICKET_CACHE_INFO_EX (96 bytes)
    uint32_t hdrLen = (uint32_t)(sizeof(KERB_PROTOCOL_MESSAGE_TYPE) + sizeof(ULONG));
    uint32_t entrySize = legacy ? (uint32_t)sizeof(KERB_TICKET_CACHE_INFO)
                                : (uint32_t)sizeof(KERB_TICKET_CACHE_INFO_EX);
    uint32_t maxTickets = (uint32_t)((retLen - hdrLen) / entrySize);

    uint32_t count = legacy
        ? ((KERB_QUERY_TKT_CACHE_RESPONSE*)retBuf)->CountOfTickets
        : ((KERB_QUERY_TKT_CACHE_EX_RESPONSE*)retBuf)->CountOfTickets;
    if (count > maxTickets) {
        DGB_DBG("[DGB] triage: ticket count %u over buffer capacity %u - capping", count, maxTickets);
        count = maxTickets;
    }

    DgbOutAccPrintf(acc, "[DGB]   %u cached ticket(s):\n", count);

    for (uint32_t i = 0; i < count; i++) {
        wchar_t server[256], realm[256];
        char startT[32], endT[32], renewT[32], flags[128];
        LONG etype;
        ULONG tflags;

        if (legacy) {
            KERB_TICKET_CACHE_INFO* t =
                &((KERB_QUERY_TKT_CACHE_RESPONSE*)retBuf)->Tickets[i];
            copy_ustr(&t->ServerName, server, 256);
            copy_ustr(&t->RealmName, realm, 256);
            fmt_filetime_utc(t->StartTime, startT, sizeof(startT));
            fmt_filetime_utc(t->EndTime, endT, sizeof(endT));
            fmt_filetime_utc(t->RenewTime, renewT, sizeof(renewT));
            etype = t->EncryptionType;
            tflags = t->TicketFlags;
        } else {
            KERB_TICKET_CACHE_INFO_EX* t =
                &((KERB_QUERY_TKT_CACHE_EX_RESPONSE*)retBuf)->Tickets[i];
            copy_ustr(&t->ServerName, server, 256);
            copy_ustr(&t->ServerRealm, realm, 256);
            fmt_filetime_utc(t->StartTime, startT, sizeof(startT));
            fmt_filetime_utc(t->EndTime, endT, sizeof(endT));
            fmt_filetime_utc(t->RenewTime, renewT, sizeof(renewT));
            etype = t->EncryptionType;
            tflags = t->TicketFlags;
        }
        decode_ticket_flags(tflags, flags, sizeof(flags));

        if (legacy) {
            //no client fields in the legacy response - print the caller's user
            DgbOutAccPrintf(acc, "[DGB]     [%u] %ls -> %ls@%ls\n",
                i, clientName ? clientName : L"?", server, realm);
        } else {
            wchar_t client[256], crealm[256];
            KERB_TICKET_CACHE_INFO_EX* t =
                &((KERB_QUERY_TKT_CACHE_EX_RESPONSE*)retBuf)->Tickets[i];
            copy_ustr(&t->ClientName, client, 256);
            copy_ustr(&t->ClientRealm, crealm, 256);
            DgbOutAccPrintf(acc, "[DGB]     [%u] %ls@%ls -> %ls@%ls\n",
                i, client, crealm, server, realm);
        }
        DgbOutAccPrintf(acc, "[DGB]         etype  %-10s(%-3d) flags  %s\n",
            etype_str(etype), etype, flags);
        DgbOutAccPrintf(acc, "[DGB]         start  %s UTC\n", startT);
        DgbOutAccPrintf(acc, "[DGB]         end    %s UTC   renew  %s UTC\n", endT, renewT);

        found++;
    }

    DgbLsaFreeReturnBuffer(retBuf);
    return found;
}


//resolve the caller's own logon session LUID via the process token

static BOOL get_own_luid(LUID* luidOut)
{
    MSVCRT$memset(luidOut, 0, sizeof(*luidOut));

    if (!g_api.pOpenProcessToken || !g_api.pGetTokenInformation) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] triage: advapi32 token exports unavailable");
        return FALSE;
    }

    HANDLE tok = NULL;
    //pseudo-handle for the current process (GetCurrentProcess always returns -1);
    //avoid the import since a BOF loader cannot resolve __imp_GetCurrentProcess
    if (!g_api.pOpenProcessToken((HANDLE)-1, TOKEN_QUERY, &tok)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] triage: OpenProcessToken unsuccessful, err=%u",
            (unsigned)DGB_GetLastError());
        return FALSE;
    }

    TOKEN_STATISTICS stats;
    MSVCRT$memset(&stats, 0, sizeof(stats));
    DWORD retLen = 0;
    BOOL ok = g_api.pGetTokenInformation(tok, TokenStatistics, &stats, sizeof(stats), &retLen);
    KERNEL32$CloseHandle(tok);

    if (!ok) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] triage: GetTokenInformation(TokenStatistics) unsuccessful, err=%u",
            (unsigned)DGB_GetLastError());
        return FALSE;
    }

    *luidOut = stats.AuthenticationId;
    return TRUE;
}


//real SeTcbPrivilege check from the process token.
//note: LsaEnumerateLogonSessions does NOT gate on SeTcb on current windows
//builds, so enumeration success must never be used to infer the privilege.

#ifndef SE_TCB_PRIVILEGE
#define SE_TCB_PRIVILEGE 7
#endif

static BOOL have_tcb_privilege(void)
{
    if (!g_api.pOpenProcessToken || !g_api.pGetTokenInformation) {
        DGB_DBG("[DGB] triage: token exports unavailable - treating SeTcbPrivilege as absent");
        return FALSE;
    }

    HANDLE tok = NULL;
    if (!g_api.pOpenProcessToken((HANDLE)-1, TOKEN_QUERY, &tok)) {
        DGB_DBG("[DGB] triage: OpenProcessToken unsuccessful, err=%u", (unsigned)DGB_GetLastError());
        return FALSE;
    }

    //size query first, then fetch
    DWORD retLen = 0;
    g_api.pGetTokenInformation(tok, TokenPrivileges, NULL, 0, &retLen);
    if (retLen == 0 || retLen > 64 * 1024) {
        KERNEL32$CloseHandle(tok);
        return FALSE;
    }

    PTOKEN_PRIVILEGES tp = (PTOKEN_PRIVILEGES)LocalAlloc(LMEM_FIXED, retLen);
    if (!tp) {
        KERNEL32$CloseHandle(tok);
        return FALSE;
    }

    BOOL ok = g_api.pGetTokenInformation(tok, TokenPrivileges, tp, retLen, &retLen);
    KERNEL32$CloseHandle(tok);
    if (!ok) {
        LocalFree(tp);
        return FALSE;
    }

    //SeTcbPrivilege is locally-known LUID {0, 7} - no LookupPrivilegeValue needed
    BOOL held = FALSE;
    for (DWORD i = 0; i < tp->PrivilegeCount; i++) {
        if (tp->Privileges[i].Luid.LowPart == SE_TCB_PRIVILEGE &&
            tp->Privileges[i].Luid.HighPart == 0 &&
            (tp->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED)) {
            held = TRUE;
            break;
        }
    }

    LocalFree(tp);
    return held;
}


//fetch session data and print one fixed-width sessions-table row;
//stores luid + user for the tickets pass. marker (may be NULL) is appended
//to flag e.g. the caller's own session. returns TRUE if row had data.

static BOOL triage_session_row(LUID luid, DGB_TRIAGE_SESSION* rec, const char* marker, DGB_OUT_ACC* acc)
{
    char luidStr[24];
    fmt_luid(luid, luidStr, sizeof(luidStr));

    rec->luid = luid;
    rec->hasData = FALSE;
    rec->user[0] = 0;

    PSECURITY_LOGON_SESSION_DATA sd = NULL;
    NTSTATUS st = DgbLsaGetLogonSessionData(&luid, &sd);
    if (st < 0 || !sd) {
        //inline status so operators can distinguish empty from broken
        DgbOutAccPrintf(acc, "[DGB]   %-14s  (session data unavailable: 0x%08x)%s\n",
            luidStr, (unsigned)st, marker ? marker : "");
        return FALSE;
    }

    wchar_t user[256], domain[256];
    copy_ustr(&sd->UserName, user, 256);
    copy_ustr(&sd->LogonDomain, domain, 256);
    wjoin(rec->user, 160, domain, user);
    rec->hasData = TRUE;

    char logonTime[32];
    fmt_filetime_utc(sd->LogonTime, logonTime, sizeof(logonTime));

    DgbOutAccPrintf(acc, "[DGB]   %-14s  %-29ls  %-17s  %-6u  %s%s\n",
        luidStr,
        rec->user,
        logon_type_str(sd->LogonType),
        sd->Session,
        logonTime,
        marker ? marker : "");

    //extra detail at verbose level
    DGB_DBG("[DGB]   session %s | auth package=%.*ls | sid=%p", luidStr,
        sd->AuthenticationPackage.Length / 2,
        sd->AuthenticationPackage.Buffer ? sd->AuthenticationPackage.Buffer : L"",
        (void*)sd->Sid);

    DgbLsaFreeReturnBuffer(sd);
    return TRUE;
}


//triage entry point

BOOL DgbTriageRun(void)
{
    uint32_t sessionsFound = 0;
    uint32_t ticketsFound = 0;
    DGB_TRIAGE_SESSION* sessions = NULL;
    PLUID list = NULL;
    ULONG count = 0;
    LUID ownLuid;
    MSVCRT$memset(&ownLuid, 0, sizeof(ownLuid));

    //connect to LSA
    HANDLE lsa = NULL;
    NTSTATUS st = DgbLsaConnectUntrusted(&lsa);
    if (st < 0 || !lsa) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] triage: LsaConnectUntrusted returned 0x%08X", (unsigned)st);
        return FALSE;
    }

    //lookup the Kerberos authentication package
    LSA_STRING pkgName;
    pkgName.Buffer = (PCHAR)"Kerberos";
    pkgName.Length = 8;
    pkgName.MaximumLength = 8;

    ULONG pkgId = 0;
    st = DgbLsaLookupAuthenticationPackage(lsa, &pkgName, &pkgId);
    if (st < 0) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] triage: Kerberos package lookup returned 0x%08X",
            (unsigned)st);
        DgbLsaDeregisterLogonProcess(lsa);
        return FALSE;
    }
    DGB_DBG("[DGB] triage: Kerberos authentication package id=%u", pkgId);

    //result accumulator - coalesce output into a few large chunks
    DGB_OUT_ACC acc;
    if (!DgbOutAccInit(&acc)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] triage: LocalAlloc returned NULL");
        DgbLsaDeregisterLogonProcess(lsa);
        return FALSE;
    }

    //honest privilege check from the process token - enumeration success
    //must NOT be used to infer SeTcb (it works unprivileged)
    BOOL haveTcb = have_tcb_privilege();
    DgbOutAccPrintf(&acc, "[DGB] triage: SeTcbPrivilege %s\n", haveTcb ? "held" : "NOT held");

    //enumeration is free intel even without SeTcb - always attempt it
    NTSTATUS enumSt = DgbLsaEnumerateLogonSessions(&count, &list);
    BOOL enumOk = (enumSt >= 0 && list && count > 0);
    if (enumOk && count > DGB_TRIAGE_MAX_SESSIONS) {
        DgbOutAccPrintf(&acc,
            "[DGB] triage: limiting session list to %u\n", DGB_TRIAGE_MAX_SESSIONS);
        count = DGB_TRIAGE_MAX_SESSIONS;
    }

    if (haveTcb) {
        //full triage: session data + caches for all sessions
        if (!enumOk) {
            DgbOutAccPrintf(&acc,
                "[DGB] triage: LsaEnumerateLogonSessions returned 0x%08X - falling back to the current logon session\n",
                (unsigned)enumSt);
            if (!get_own_luid(&ownLuid)) {
                DgbOutAccFree(&acc);
                DgbLsaDeregisterLogonProcess(lsa);
                return FALSE;
            }
            count = 1;
        }
        sessionsFound = count;

        sessions = (DGB_TRIAGE_SESSION*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT,
            count * sizeof(DGB_TRIAGE_SESSION));
        if (!sessions) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] triage: LocalAlloc returned NULL");
            DgbOutAccFree(&acc);
            if (list) DgbLsaFreeReturnBuffer(list);
            DgbLsaDeregisterLogonProcess(lsa);
            return FALSE;
        }

        //pass 1: sessions table
        DgbOutAccPrintf(&acc, "[DGB] Logon sessions:\n");
        DgbOutAccPrintf(&acc, "[DGB]   %-14s  %-29ls  %-17ls  %-6s  %s\n",
            "LUID", L"User", L"LogonType", "SessID", "LogonTime (UTC)");

        for (ULONG i = 0; i < count; i++) {
            if (enumOk) sessions[i].luid = list[i];
            else sessions[i].luid = ownLuid;
            triage_session_row(sessions[i].luid, &sessions[i], enumOk ? NULL : "  (current beacon)", &acc);
        }

        //pass 2: ticket caches (all sessions - system LUIDs can hold machine
        //tickets even when session data is unavailable)
        DgbOutAccPrintf(&acc, "[DGB] Ticket cache:\n");
        for (ULONG i = 0; i < count; i++) {
            char luidStr[24];
            fmt_luid(sessions[i].luid, luidStr, sizeof(luidStr));
            if (sessions[i].hasData) {
                DgbOutAccPrintf(&acc, "[DGB]  %s (%ls):\n", luidStr, sessions[i].user);
            } else {
                DgbOutAccPrintf(&acc, "[DGB]  %s:\n", luidStr);
            }
            ticketsFound += triage_print_tickets(lsa, pkgId, sessions[i].luid, FALSE, NULL, &acc);
        }

        LocalFree(sessions);
    } else {
        //no SeTcb: full triage of the caller's own session only.
        //foreign session data and foreign cache queries need SeTcb.
        if (!get_own_luid(&ownLuid)) {
            DgbOutAccFree(&acc);
            if (list) DgbLsaFreeReturnBuffer(list);
            DgbLsaDeregisterLogonProcess(lsa);
            return FALSE;
        }
        sessionsFound = 1;

        DGB_TRIAGE_SESSION own;
        MSVCRT$memset(&own, 0, sizeof(own));

        DgbOutAccPrintf(&acc, "[DGB] Current session:\n");
        DgbOutAccPrintf(&acc, "[DGB]   %-14s  %-29ls  %-17ls  %-6s  %s\n",
            "LUID", L"User", L"LogonType", "SessID", "LogonTime (UTC)");
        triage_session_row(ownLuid, &own, "  (current beacon)", &acc);

        DgbOutAccPrintf(&acc, "[DGB] Ticket cache:\n");
        {
            char luidStr[24];
            fmt_luid(ownLuid, luidStr, sizeof(luidStr));
            if (own.hasData) {
                DgbOutAccPrintf(&acc, "[DGB]  %s (%ls):\n", luidStr, own.user);
            } else {
                DgbOutAccPrintf(&acc, "[DGB]  %s:\n", luidStr);
            }
        }
        //legacy message with zeroed LogonId = current session, no SeTcb needed
        ticketsFound += triage_print_tickets(lsa, pkgId, ownLuid, TRUE,
            own.hasData ? own.user : L"?", &acc);

        //secondary: the enumerated LUID list is valuable targeting intel even
        //when per-session details are restricted (you can see a DA session
        //EXISTS without being able to read it)
        if (enumOk) {
            DgbOutAccPrintf(&acc,
                "[DGB] Other logon sessions (SeTcbPrivilege absent - details limited):\n");
            DgbOutAccPrintf(&acc, "[DGB]   %-14s  %-29ls  %-17ls  %-6s  %s\n",
                "LUID", L"User", L"LogonType", "SessID", "LogonTime (UTC)");

            for (ULONG i = 0; i < count; i++) {
                BOOL isOwn = (list[i].LowPart == ownLuid.LowPart &&
                              list[i].HighPart == ownLuid.HighPart);
                DGB_TRIAGE_SESSION rec;
                MSVCRT$memset(&rec, 0, sizeof(rec));
                //let the inline status code speak for rows that fail
                triage_session_row(list[i], &rec, isOwn ? "  (current beacon)" : NULL, &acc);
            }
        } else {
            DgbOutAccPrintf(&acc,
                "[DGB] triage: cannot enumerate sessions (status=0x%08X)\n", (unsigned)enumSt);
        }
    }

    if (haveTcb) {
        DgbOutAccPrintf(&acc, "[DGB] triage complete: %u session(s), %u ticket(s)\n",
            sessionsFound, ticketsFound);
    } else {
        DgbOutAccPrintf(&acc,
            "[DGB] triage complete: %u session(s) listed (details limited without SeTcbPrivilege), %u ticket(s) in the current session\n",
            enumOk ? count : 0, ticketsFound);
    }

    //cleanup
    DgbOutAccFlush(&acc);
    DgbOutAccFree(&acc);
    if (list) DgbLsaFreeReturnBuffer(list);
    DgbLsaDeregisterLogonProcess(lsa);

    return TRUE;
}
