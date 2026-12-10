//dgb_triage.h - Kerberos ticket cache triage listing mode for BOF
//kerbeus-style triage: enumerate logon sessions and their ticket caches
#ifndef DGB_TRIAGE_H
#define DGB_TRIAGE_H

#include "beacon.h"
#include "dgb_types.h"

//run triage: enumerate logon sessions (if SeTcbPrivilege) and query
//kerberos ticket caches via the Kerberos authentication package.
//pure cache query - works with Credential Guard enabled.
BOOL DgbTriageRun(void);

#endif //dG_TRIAGE_H
