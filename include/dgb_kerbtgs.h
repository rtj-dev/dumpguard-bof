//dgb_kerbtgs.h - kerbtgs mode: service ticket (kirbi) via RCG CredIso Kerberos
#ifndef DGB_KERBTGS_H
#define DGB_KERBTGS_H

#include "dgb_types.h"
#include "dgb_buffer.h"

//kerbtgs extraction: given the redirected TSRemoteGuardCreds (which carry a
//KERB_TICKET_LOGON for the "Kerberos" package), mint a service ticket for
//spn ("svc/host" form) using the CredIso Kerberos interface and repack the
//result as KRB-CRED. outputs the base64-encoded kirbi into kirbiB64Out.
//domainOfAcct/usernameOfAcct are the machine account realm/user used for the
//AS-REQ (needed to derive the service-ticket long-term key).
//procDomain/procUser are the impersonated user's realm/user for the
//authenticator's client identity.
BOOL DgbKerbtgsFromTSCreds(
    const TSCredentials* creds,
    ULONG_PTR tssspCtxHigh,
    const wchar_t* spn,
    const wchar_t* tgsDomain,
    const wchar_t* acctRealm,
    const wchar_t* acctUser,
    const wchar_t* acctPass,
    const wchar_t* procDomain,
    const wchar_t* procUser,
    DGB_BUFFER* kirbiB64Out);

//per-run reset of kerbtgs module state (CG key blob / TGT endtime) - called
//from go_impl so key material doesn't persist between runs
void DgbKerbtgsResetState(void);

#endif //dG_KERBTGS_H
