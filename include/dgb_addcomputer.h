//dgb_addcomputer.h - LDAPS machine account creation mode for BOF
//creates an SPN-enabled machine account using the caller's token
#ifndef DGB_ADDCOMPUTER_H
#define DGB_ADDCOMPUTER_H

#include "beacon.h"
#include "dgb_types.h"

//create a machine account via LDAP (GSS-SPNEGO bind with current token).
//nameIn may be NULL (generates 11 random alphanumeric chars - no fixed
//prefix, a name prefix would be a static IoC); domainIn may be NULL
//(defaults to the current user's DNS domain); dcIn may be NULL
//(dc:<hostname> override - otherwise the DC locator is used, falling
//back to the domain FQDN). preferPlainLdap uses ldap/389 with SASL
//signing+sealing instead of ldaps/636 (also the automatic fallback
//when ldaps reports server-down).
BOOL DgbAddComputerRun(const wchar_t* nameIn, const wchar_t* domainIn, const wchar_t* dcIn, BOOL preferPlainLdap);

//removecomputer: delete a machine account we created (LDAPS + SASL seal,
//same bind path as addcomputer). name with or without trailing '$'
BOOL DgbRemoveComputerRun(const wchar_t* nameIn, const wchar_t* domainIn, const wchar_t* dcIn, BOOL preferPlainLdap);

#endif //dG_ADDCOMPUTER_H
