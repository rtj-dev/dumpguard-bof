//dgb_types.h - DumpGuard BOF Type Definitions

#ifndef DGB_TYPES_H
#define DGB_TYPES_H

#ifdef BOF
#include "beacon.h"
#else
#include <winsock2.h>
#include <windows.h>
#endif

#include <stdint.h>

//NTSTATUS codes
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS          ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED    ((NTSTATUS)0xC00000BBL)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#endif

//buffer sizes
#define DGB_MAX_TOKEN_SIZE    65536   //SPNEGO tokens
#define DGB_MAX_ASN1_BUFFER   32768   //ASN.1 builds
#define DGB_MAX_CRED_BUFFER   16384   //credentials
#define DGB_MAX_KRB_MSG       8192    //KERBeros messages
#define DGB_MAX_KEY_SIZE      32      //AES-256 key
#define DGB_MAX_HASH_SIZE     64      //SHA-512

//verbosity flag - 0 = quiet (errors only), 1 = verbose debug output
extern int g_dgbVerbose;

//kerbtgs crash-bisection staging: ktstage:<N> stops the chain cleanly right
//before RPC-touching call N so a crash can be bisected across runs even when
//buffered output is lost. g_ktStopped marks a clean stage stop (not a failure)
extern int g_ktStage;
extern int g_ktStopped;

//kerbtgs experiment knobs: ktkey:raw passes the CG key blob including
//its inner OCTET STRING TLV (default 0 = peeled, matches the reference
//decoder); ktcname:<user> overrides the CARA authenticator client name
//(default empty = the process identity, matching the reference);
//ktauth:empty sends an empty authorization-data list instead of the
//reference's zeroed-element encoding; ktcksum:null sends a NULL GssChecksum
//(the IDL marks it optional) to isolate the checksum blob server-side;
//ktctype:<n> overrides the ComputeTgsChecksum checksum type (signed decimal;
//a KEYED type forces the server to unwrap the CG key blob - the blob-vs-CARA
//discriminator). 0 = the reference's plain md5 (7)
extern int g_ktKeyRaw;
extern wchar_t g_ktCname[128];
extern int g_ktAuthEmpty;
extern int g_ktCksumNull;
extern int g_ktCtype;

//ktneg: call RemoteCallKerbNegotiateVersion (0x100) before CTC and print the
//server's expected KerbCredIso protocol version (26100 CARA diagnostics)
extern int g_ktNeg;

//kttill: TGS-REQ till override. empty = TGT endtime (native default);
//"2100" = the reference's legacy placeholder; otherwise a 15-char
//GeneralizedTime used verbatim
extern char g_ktTill[24];

//key-material auth vehicle: supply the machine account's precomputed key
//instead of its plaintext password. NONE = default plaintext string2key
//path; AES128/AES256 = precomputed AES keys (skip string2key).
//operational (kept in prod builds)
#define DGB_KEYMODE_NONE   0
#define DGB_KEYMODE_AES128 2
#define DGB_KEYMODE_AES256 3
extern int g_dgbKeyMode;
extern uint8_t g_dgbKeyBytes[32];
extern uint32_t g_dgbKeyLen;

//fires when g_ktStage == n: marks a clean stop and prints the marker
BOOL DgbKtGate(int n, const char* what);

//debug output - no-ops unless 'verbose' keyword was passed.
//DGB_PROD (make prod): the entire debug surface compiles OUT - DGB_DBG is a
//no-op, gates become constant-false (dead branches and their strings are
//eliminated by the compiler), and the kt* knobs are rejected at parse time
#ifdef DGB_PROD
#define DGB_DBG(...) do { } while (0)
#define KT_GATE(n, what) (FALSE)
#else
#define DGB_DBG(...) do { if (g_dgbVerbose) BeaconPrintf(CALLBACK_OUTPUT, __VA_ARGS__); } while (0)
#define KT_GATE(n, what) DgbKtGate((n), (what))
#endif

//flow-quiet mode (all-mode non-verbose): per-identity error chatter is
//downgraded to debug so the curated block stays the only output; failure
//reasons still surface via the curated Failed-identities section
extern int g_dgbFlowQuiet;
#define DGB_ERR(...) do { if (g_dgbFlowQuiet) { DGB_DBG(__VA_ARGS__); } else { BeaconPrintf(CALLBACK_ERROR, __VA_ARGS__); } } while (0)


typedef struct _DG_BUFFER {
    uint8_t* data;
    uint32_t length;
    uint32_t capacity;
} DGB_BUFFER;


#pragma pack(push, 8)

typedef uint8_t  ASN1uint8_t;
typedef int8_t   ASN1int8_t;
typedef uint16_t ASN1uint16_t;
typedef int16_t  ASN1int16_t;
typedef uint32_t ASN1uint32_t;
typedef int32_t  ASN1int32_t;
typedef uint8_t  ASN1octet_t;
typedef uint8_t  ASN1bool_t;
typedef int32_t  ASN1enum_t;
typedef uint16_t ASN1choice_t;

typedef struct {
    ASN1uint32_t length;
    ASN1octet_t* value;
} ASN1octetstring_t;

typedef struct {
    ASN1uint32_t length;
    ASN1octet_t* value;
} ASN1bitstring_t;

typedef struct {
    ASN1uint32_t length;
    ASN1octet_t* value;
} ASN1intx_t;

typedef char ASN1char_t;

typedef struct {
    ASN1uint32_t length;
    ASN1char_t* value;
} ASN1charstring_t;

typedef ASN1char_t* ASN1ztcharstring_t;

typedef struct {
    ASN1uint16_t year;
    ASN1uint8_t  month;
    ASN1uint8_t  day;
    ASN1uint8_t  hour;
    ASN1uint8_t  minute;
    ASN1uint8_t  second;
    ASN1uint16_t millisecond;
    ASN1bool_t   universal;
    ASN1int16_t  diff;
} ASN1generalizedtime_t;

//object Identifier - array of uint32_t components
typedef struct {
    ASN1uint16_t count;    //number of components
    ASN1uint32_t* value;   //array of components
} ASN1objectidentifier_t;

typedef ASN1ztcharstring_t KERB_REALM;
typedef ASN1generalizedtime_t KERB_TIME;

typedef struct {
    ASN1uint32_t length;
    void* encoded;
} ASN1open_t;

#pragma pack(pop)


#pragma pack(push, 8)

//forward declarations for pointer types
typedef struct _KERB_PRINCIPAL_NAME_name_string* PKERB_PRINCIPAL_NAME_name_string;
typedef struct _KERB_KDC_REQUEST_BODY_encryption_type* PKERB_KDC_REQUEST_BODY_encryption_type;
typedef struct _KERB_KDC_REQUEST_preauth_data* PKERB_KDC_REQUEST_preauth_data;
typedef struct _PKERB_HOST_ADDRESSES* PPKERB_HOST_ADDRESSES;
typedef struct _PKERB_AUTHORIZATION_DATA* PPKERB_AUTHORIZATION_DATA;

typedef struct _KERB_PRINCIPAL_NAME_name_string {
    struct _KERB_PRINCIPAL_NAME_name_string* next;
    ASN1ztcharstring_t value;
} KERB_PRINCIPAL_NAME_name_string_Element;

typedef struct {
    ASN1int32_t name_type;
    KERB_PRINCIPAL_NAME_name_string_Element* name_string;
} KERB_PRINCIPAL_NAME;

typedef struct {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t o[1];
    };
    ASN1int32_t encryption_type;
#define version_present 0x80
    ASN1int32_t version;
    ASN1octetstring_t cipher_text;
} KERB_ENCRYPTED_DATA;

typedef struct {
    ASN1int32_t keytype;
    ASN1octetstring_t keyvalue;
} KERB_ENCRYPTION_KEY_ASN1;

typedef struct {
    ASN1int32_t checksum_type;
    ASN1octetstring_t checksum;
} KERB_CHECKSUM;

typedef struct {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t o[1];
    };
    ASN1int32_t ticket_version;
    KERB_REALM realm;
    KERB_PRINCIPAL_NAME server_name;
    KERB_ENCRYPTED_DATA encrypted_part;
#define ticket_extensions_present 0x80
    void* ticket_extensions;  //PPKERB_TICKET_EXTENSIONS
} KERB_TICKET;

typedef struct {
    ASN1int32_t version;
    ASN1int32_t message_type;
    KERB_TICKET ticket;
} KERB_TGT_REPLY;

typedef struct {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t o[1];
    };
    ASN1int32_t version;
    ASN1int32_t message_type;
#define KERB_TGT_REQUEST_server_name_present 0x80
    KERB_PRINCIPAL_NAME server_name;
#define server_realm_present 0x40
    KERB_REALM server_realm;
} KERB_TGT_REQUEST;

typedef ASN1bitstring_t KERB_AP_OPTIONS;
typedef ASN1bitstring_t KERB_KDC_OPTIONS;
typedef ASN1bitstring_t KERB_TICKET_FLAGS;

typedef struct {
    ASN1int32_t version;
    ASN1int32_t message_type;
    KERB_AP_OPTIONS ap_options;
    KERB_TICKET ticket;
    KERB_ENCRYPTED_DATA authenticator;
} KERB_AP_REQUEST;

typedef struct {
    ASN1int32_t version;
    ASN1int32_t message_type;
    KERB_ENCRYPTED_DATA encrypted_part;
} KERB_AP_REPLY;

typedef struct {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t o[1];
    };
    KERB_TIME client_time;
    ASN1int32_t client_usec;
#define KERB_ENCRYPTED_AP_REPLY_subkey_present 0x80
    KERB_ENCRYPTION_KEY_ASN1 subkey;
#define KERB_ENCRYPTED_AP_REPLY_sequence_number_present 0x40
    ASN1uint32_t sequence_number;
} KERB_ENCRYPTED_AP_REPLY;

typedef struct {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t o[1];
    };
    ASN1int32_t authenticator_version;
    KERB_REALM client_realm;
    KERB_PRINCIPAL_NAME client_name;
#define checksum_present 0x80
    KERB_CHECKSUM checksum;
    ASN1int32_t client_usec;
    KERB_TIME client_time;
#define KERB_AUTHENTICATOR_subkey_present 0x40
    KERB_ENCRYPTION_KEY_ASN1 subkey;
#define KERB_AUTHENTICATOR_sequence_number_present 0x20
    ASN1intx_t sequence_number;
#define KERB_AUTHENTICATOR_authorization_data_present 0x10
    void* authorization_data;  
} KERB_AUTHENTICATOR;


typedef struct _KERB_KDC_REQUEST_BODY_encryption_type {
    struct _KERB_KDC_REQUEST_BODY_encryption_type* next;
    ASN1int32_t value;
} KERB_KDC_REQUEST_BODY_encryption_type_Element;

typedef struct {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t o[1];
    };
    KERB_KDC_OPTIONS kdc_options;
#define KERB_KDC_REQUEST_BODY_client_name_present 0x80
    KERB_PRINCIPAL_NAME client_name;
    KERB_REALM realm;
#define KERB_KDC_REQUEST_BODY_server_name_present 0x40
    KERB_PRINCIPAL_NAME server_name;
#define KERB_KDC_REQUEST_BODY_starttime_present 0x20
    KERB_TIME starttime;
    KERB_TIME endtime;
#define KERB_KDC_REQUEST_BODY_renew_until_present 0x10
    KERB_TIME renew_until;
    ASN1int32_t nonce;
    KERB_KDC_REQUEST_BODY_encryption_type_Element* encryption_type;
#define addresses_present 0x8
    void* addresses;  
#define enc_authorization_data_present 0x4
    KERB_ENCRYPTED_DATA enc_authorization_data;
#define additional_tickets_present 0x2
    void* additional_tickets;  
} KERB_KDC_REQUEST_BODY;

typedef struct {
    ASN1int32_t preauth_data_type;
    ASN1octetstring_t preauth_data;
} KERB_PA_DATA;

typedef struct _KERB_KDC_REQUEST_preauth_data {
    struct _KERB_KDC_REQUEST_preauth_data* next;
    KERB_PA_DATA value;
} KERB_KDC_REQUEST_preauth_data_Element;

typedef struct {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t o[1];
    };
    ASN1int32_t version;
    ASN1int32_t message_type;
#define KERB_KDC_REQUEST_preauth_data_present 0x80
    KERB_KDC_REQUEST_preauth_data_Element* preauth_data;
    KERB_KDC_REQUEST_BODY request_body;
} KERB_KDC_REQUEST;

typedef KERB_KDC_REQUEST KERB_AS_REQUEST;

//KERB_KDC_REPLY structures
typedef struct _KERB_KDC_REPLY_preauth_data {
    struct _KERB_KDC_REPLY_preauth_data* next;
    KERB_PA_DATA value;
} KERB_KDC_REPLY_preauth_data_Element;

typedef struct {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t o[1];
    };
    ASN1int32_t version;
    ASN1int32_t message_type;
#define KERB_KDC_REPLY_preauth_data_present 0x80
    KERB_KDC_REPLY_preauth_data_Element* preauth_data;
    KERB_REALM client_realm;
    KERB_PRINCIPAL_NAME client_name;
    KERB_TICKET ticket;
    KERB_ENCRYPTED_DATA encrypted_part;
} KERB_KDC_REPLY;

typedef KERB_KDC_REPLY KERB_AS_REPLY;

//ETYPE_INFO2 for preauth
typedef struct _ETYPE_INFO2 {
    struct _ETYPE_INFO2* next;
    struct {
        union {
            ASN1uint16_t bit_mask;
            ASN1octet_t o[1];
        };
        ASN1int32_t etype;
#define ETYPE_INFO2_ENTRY_salt_present 0x80
        ASN1ztcharstring_t salt;
#define s2kparams_present 0x40
        ASN1octetstring_t s2kparams;
    } value;
} ETYPE_INFO2_Element;

//KERB_ENCRYPTED_TIMESTAMP
typedef struct {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t o[1];
    };
    KERB_TIME timestamp;
#define KERB_ENCRYPTED_TIMESTAMP_usec_present 0x80
    ASN1int32_t usec;
} KERB_ENCRYPTED_TIMESTAMP;

//KERB_ENCRYPTED_KDC_REPLY
typedef struct _PKERB_LAST_REQUEST {
    struct _PKERB_LAST_REQUEST* next;
    struct {
        ASN1int32_t last_request_type;
        KERB_TIME last_request_value;
    } value;
} PKERB_LAST_REQUEST_Element;

typedef struct {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t o[1];
    };
    KERB_ENCRYPTION_KEY_ASN1 session_key;
    PKERB_LAST_REQUEST_Element* last_request;
    ASN1int32_t nonce;
#define key_expiration_present 0x80
    KERB_TIME key_expiration;
    KERB_TICKET_FLAGS flags;
    KERB_TIME authtime;
#define KERB_ENCRYPTED_KDC_REPLY_starttime_present 0x40
    KERB_TIME starttime;
    KERB_TIME endtime;
#define KERB_ENCRYPTED_KDC_REPLY_renew_until_present 0x20
    KERB_TIME renew_until;
    KERB_REALM server_realm;
    KERB_PRINCIPAL_NAME server_name;
#define KERB_ENCRYPTED_KDC_REPLY_client_addresses_present 0x10
    void* client_addresses;  
#define encrypted_pa_data_present 0x8
    void* encrypted_pa_data;  
} KERB_ENCRYPTED_KDC_REPLY;

typedef KERB_ENCRYPTED_KDC_REPLY KERB_ENCRYPTED_AS_REPLY;

typedef struct {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t o[1];
    };
    ASN1int32_t version;
    ASN1int32_t message_type;
#define client_time_present 0x80
    KERB_TIME client_time;
#define client_usec_present 0x40
    ASN1int32_t client_usec;
    KERB_TIME server_time;
    ASN1int32_t server_usec;
    ASN1int32_t error_code;
#define client_realm_present 0x20
    KERB_REALM client_realm;
#define KERB_ERROR_client_name_present 0x10
    KERB_PRINCIPAL_NAME client_name;
    KERB_REALM realm;
    KERB_PRINCIPAL_NAME server_name;
#define error_text_present 0x8
    ASN1charstring_t error_text;
#define error_data_present 0x4
    ASN1octetstring_t error_data;
} KERB_ERROR;

//KERB_PA_PAC_REQUEST
typedef struct {
    ASN1bool_t include_pac;
} KERB_PA_PAC_REQUEST;

//KERB_TRANSITED_ENCODING
typedef struct {
    ASN1int32_t transited_type;
    ASN1octetstring_t contents;
} KERB_TRANSITED_ENCODING;

//KERB_ENCRYPTED_TICKET (encrypted part of ticket)
typedef struct {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t o[1];
    };
    KERB_TICKET_FLAGS flags;
    KERB_ENCRYPTION_KEY_ASN1 key;
    KERB_REALM client_realm;
    KERB_PRINCIPAL_NAME client_name;
    KERB_TRANSITED_ENCODING transited;
    KERB_TIME authtime;
#define KERB_ENCRYPTED_TICKET_starttime_present 0x80
    KERB_TIME starttime;
    KERB_TIME endtime;
#define KERB_ENCRYPTED_TICKET_renew_until_present 0x40
    KERB_TIME renew_until;
#define KERB_ENCRYPTED_TICKET_client_addresses_present 0x20
    PPKERB_HOST_ADDRESSES client_addresses;
#define KERB_ENCRYPTED_TICKET_authorization_data_present 0x10
    PPKERB_AUTHORIZATION_DATA authorization_data;
} KERB_ENCRYPTED_TICKET;

//host addresses structure (needed for KERB_ENCRYPTED_TICKET)
typedef struct {
    ASN1int32_t addr_type;
    ASN1octetstring_t address;
} PKERB_HOST_ADDRESSES_Seq;

typedef struct _PKERB_HOST_ADDRESSES {
    PPKERB_HOST_ADDRESSES next;
    PKERB_HOST_ADDRESSES_Seq value;
} PKERB_HOST_ADDRESSES_Element;

//authorization data structure (needed for KERB_ENCRYPTED_TICKET)
typedef struct {
    ASN1int32_t auth_data_type;
    ASN1octetstring_t auth_data;
} PKERB_AUTHORIZATION_DATA_Seq;

typedef struct _PKERB_AUTHORIZATION_DATA {
    PPKERB_AUTHORIZATION_DATA next;
    PKERB_AUTHORIZATION_DATA_Seq value;
} PKERB_AUTHORIZATION_DATA_Element;

#pragma pack(pop)

// ============================================================
//tSRequest / CredSSP Structures
// ============================================================
#pragma pack(push, 8)

typedef struct _NegoData {
    struct _NegoData* Next;
    ASN1octetstring_t NegoToken;
} NegoData;

#define TSREQUEST_HAS_NEGOTOKENS   0x80
#define TSREQUEST_HAS_AUTHINFO     0x40
#define TSREQUEST_HAS_PUBKEYAUTH   0x20
#define TSREQUEST_HAS_ERRORCODE    0x10
#define TSREQUEST_HAS_CLIENTNONCE  0x08

typedef struct {
    ASN1uint8_t Flags;
    ASN1int32_t Version;
    NegoData* NegoTokens;
    ASN1octetstring_t AuthInfo;
    ASN1octetstring_t PubKeyAuth;
    ASN1int32_t ErrorCode;
    ASN1octetstring_t ClientNonce;
} TSRequest;

typedef enum {
    TsCredTypePassword = 1,
    TsCredTypeSmartCard = 2,
    TsCredTypeLoopback = 4,
    TsCredTypeRemoteGuard = 6,
} TSCREDENTIAL_TYPE;

typedef struct {
    ASN1int32_t CredType;
    ASN1octetstring_t Credentials;
} TSCredentials;

typedef struct {
    ASN1octetstring_t DomainName;
    ASN1octetstring_t UserName;
    ASN1octetstring_t Password;
} TSPasswordCreds;

typedef struct {
    ASN1octetstring_t PackageName;
    ASN1octetstring_t CredBuffer;
} TSRemoteGuardPackageCred;

typedef struct _TSRemoteGuardCreds_supplementalCreds {
    struct _TSRemoteGuardCreds_supplementalCreds* Next;
    TSRemoteGuardPackageCred Value;
} TSRemoteGuardCreds_supplementalCreds;

#define TSREMOTEGUARDCREDS_HAS_SUPPLEMENTAL_CREDS 0x80

typedef struct {
    ASN1uint8_t Flags;
    TSRemoteGuardPackageCred LogonCred;
    TSRemoteGuardCreds_supplementalCreds* SupplementalCreds;
} TSRemoteGuardCreds;

typedef enum {
    TsRemoteGuardv1 = 0,
} TSRemoteGuardVersion;

#define TSREMOTEGUARDINNERPACKET_HAS_VERSION    0x80
#define TSREMOTEGUARDINNERPACKET_HAS_EXTENSION  0x40

typedef struct {
    ASN1uint8_t Flags;
    TSRemoteGuardVersion Version;
    ASN1octetstring_t PackageName;
    ASN1octetstring_t Buffer;
    ASN1open_t Extension;
} TSRemoteGuardInnerPacket;

#pragma pack(pop)


typedef enum {
    DGB_MsvCredKey_InvalidCredKey            = 0,
    DGB_MsvCredKey_DeprecatedIUMCredKey      = 1,
    DGB_MsvCredKey_DomainUserCredKey         = 2,
    DGB_MsvCredKey_LocalUserCredKey          = 3,
    DGB_MsvCredKey_ExternallySuppliedCredKey = 4
} DGB_MSV1_0_CREDENTIAL_KEY_TYPE;

typedef enum {
    DGB_MsvCredVersion_V1      = 0,
    DGB_MsvCredVersion_V2      = 2,
    DGB_MsvCredVersion_V3      = 4,
    DGB_MsvCredVersion_IUM     = 0xffff0001u,
    DGB_MsvCredVersion_REMOTE  = 0xffff0002u,
    DGB_MsvCredVersion_ARSO    = 0xffff0003u,
    DGB_MsvCredVersion_INVALID = 0xffffffffu
} DGB_MSV1_0_CRED_VERSION;

typedef enum {
    DGB_MsvCredFlag_LmPresent      = 0x0001,
    DGB_MsvCredFlag_NtPresent      = 0x0002,
    DGB_MsvCredFlag_CredKeyPresent = 0x0008,
    DGB_MsvCredFlag_ShaPresent     = 0x0010,
} DGB_MSV1_0_CRED_FLAGS;

#pragma pack(push, 1)
typedef struct {
    DGB_MSV1_0_CRED_VERSION Version;
    DGB_MSV1_0_CRED_FLAGS Flags;
    BYTE CredentialKey[20];
    DGB_MSV1_0_CREDENTIAL_KEY_TYPE CredentialKeyType;
    int32_t EncryptedCredsSize;
    // followed by EncryptedCreds[EncryptedCredsSize] bytes
} MSV1_0_REMOTE_SUPPLEMENTAL_CREDENTIAL_HEADER;
#pragma pack(pop)

#pragma pack(push, 4)
typedef struct {
    BYTE NtPasswordPresent;
    BYTE LmPasswordPresent;
    BYTE ShaPasswordPresent;
    DGB_MSV1_0_CREDENTIAL_KEY_TYPE CredentialKeyType;
    BYTE CredentialKeySecret[20];
    int32_t EncryptedSize;
    PVOID EncryptedSecrets;
} MSV1_0_REMOTE_ENCRYPTED_SECRETS;
#pragma pack(pop)

typedef enum {
    RemoteCallNtlmMinimum                       = 0x200,
    RemoteCallNtlmNegotiateVersion              = 0x200,
    RemoteCallNtlmProtectCredential             = 0x201,
    RemoteCallNtlmLm20GetNtlm3ChallengeResponse = 0x202,
    RemoteCallNtlmCalculateNtResponse           = 0x203,
    RemoteCallNtlmCalculateUserSessionKeyNt     = 0x204,
    RemoteCallNtlmCompareCredentials            = 0x205,
    RemoteCallNtlmMaximum                       = 0x2ff,
    RemoteCallInvalid                           = 0xffff
} RemoteGuardCallId;

#pragma pack(push, 1)
typedef struct { BYTE Data[8]; } NT_CHALLENGE;
typedef struct { BYTE Data[24]; } NT_RESPONSE;
#pragma pack(pop)

typedef struct {
    RemoteGuardCallId CallId;
    PVOID NtChallenge;   // -> NT_CHALLENGE
    PVOID Credential;    // -> MSV1_0_REMOTE_ENCRYPTED_SECRETS
} NtlmCredIsoRemoteInput_CalculateNtResponse;

typedef struct {
    RemoteGuardCallId CallId;
    int32_t Status;
    NT_RESPONSE NtResponse;
} NtlmCredIsoRemoteOutput_CalculateNtResponse;

#pragma pack(push, 4)
typedef struct {
    uint16_t AlwaysOne;
    uint16_t Sequence;
    uint32_t Reserved1;
    uint32_t Reserved2;
    uint32_t Reserved3;
} NtlmCredIsoRemoteHeader;
#pragma pack(pop)


typedef enum {
    SPNEGO_accept_completed    = 0,
    SPNEGO_accept_incomplete   = 1,
    SPNEGO_reject              = 2,
    SPNEGO_request_mic         = 3,
} SPNEGO_NEGSTATE;

//negResult enum (matches SPNEGO spec)
typedef enum NegResult {
    accept_completed   = 0,
    accept_incomplete  = 1,
    reject             = 2,
} NegResult;

//context flags for SPNEGO
#define delegFlag    0x80
#define mutualFlag   0x40
#define replayFlag   0x20
#define sequenceFlag 0x10
#define anonFlag     0x8
#define confFlag     0x4
#define integFlag    0x2

typedef ASN1bitstring_t ContextFlags;
typedef ASN1objectidentifier_t MechType;
typedef ASN1octetstring_t MechSpecInfo;

//mechTypeList (linked list)
typedef struct MechTypeList* PMechTypeList;
typedef struct MechTypeList {
    PMechTypeList next;
    MechType      value;
} MechTypeList_Element;
typedef PMechTypeList SavedMechTypeList;

//negHints
#define hintName_present    0x80
#define hintAddress_present 0x40
typedef struct NegHints {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t  o[1];
    };
    ASN1ztcharstring_t hintName;
    ASN1octetstring_t  hintAddress;
} NegHints;

//negTokenInit
#define NegTokenInit_reqFlags_present     0x80
#define NegTokenInit_mechToken_present    0x40
#define NegTokenInit_mechListMIC_present  0x20
typedef struct NegTokenInit {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t  o[1];
    };
    PMechTypeList     mechTypes;
    ContextFlags      reqFlags;
    ASN1octetstring_t mechToken;
    ASN1octetstring_t mechListMIC;
} NegTokenInit;

//negTokenInit2
#define NegTokenInit2_mechTypes_present   0x80
#define NegTokenInit2_reqFlags_present    0x40
#define NegTokenInit2_mechToken_present   0x20
#define NegTokenInit2_mechListMIC_present 0x10
#define NegTokenInit2_negHints_present    0x8
typedef struct NegTokenInit2 {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t  o[1];
    };
    PMechTypeList     mechTypes;
    ContextFlags      reqFlags;
    ASN1octetstring_t mechToken;
    ASN1octetstring_t mechListMIC;
    NegHints          negHints;
} NegTokenInit2;

//negTokenTarg
#define negResult_present                0x80
#define supportedMech_present            0x40
#define responseToken_present            0x20
#define NegTokenTarg_mechListMIC_present 0x10
typedef struct NegTokenTarg {
    union {
        ASN1uint16_t bit_mask;
        ASN1octet_t  o[1];
    };
    NegResult         negResult;
    MechType          supportedMech;
    ASN1octetstring_t responseToken;
    ASN1octetstring_t mechListMIC;
} NegTokenTarg;

//negotiationToken (CHOICE)
#define negTokenInit_chosen   1
#define negTokenTarg_chosen   2
#define negTokenInit2_chosen  3
typedef struct NegotiationToken {
    ASN1choice_t choice;
    union {
        NegTokenInit  negTokenInit;
        NegTokenTarg  negTokenTarg;
        NegTokenInit2 negTokenInit2;
    } u;
} NegotiationToken;

//initialNegToken
typedef struct InitialNegToken {
    MechType         spnegoMech;
    NegotiationToken negToken;
} InitialNegToken;


#define KERBEROS_VERSION  5
#define KERBEROS_REVISION 6

//message types
#define KRB_AS_REQ        10
#define KRB_AS_REP        11
#define KRB_TGS_REQ       12
#define KRB_TGS_REP       13
#define KRB_AP_REQ        14
#define KRB_AP_REP        15
#define KRB_ERROR         30

//principal name types
#define KRB_NT_UNKNOWN        0
#define KRB_NT_PRINCIPAL      1
#define KRB_NT_SRV_INST       2
#define KRB_NT_SRV_HST        3
#define KRB_NT_SRV_XHST       4
#define KRB_NT_UID            5
#define KRB_NT_ENTERPRISE     10

//encryption types
#define ETYPE_AES256_CTS_HMAC_SHA1_96  18
#define ETYPE_AES128_CTS_HMAC_SHA1_96  17
#define ETYPE_ARCFOUR_HMAC_MD5         23

//PA-DATA types
#define PA_TGS_REQ           1
#define PA_ENC_TIMESTAMP     2
#define PA_PW_SALT           3
#define PA_ETYPE_INFO        11
#define PA_ETYPE_INFO2       19
#define PA_PAC_REQUEST       128
#define PA_FOR_USER          129
#define PA_S4U_X509_USER     130

//AP Options
#define KERB_AP_OPTIONS_reserved        0x80000000
#define KERB_AP_OPTIONS_use_session_key 0x40000000
#define KERB_AP_OPTIONS_mutual_required 0x20000000

//KDC Options
#define KERB_KDC_OPTIONS_forwardable       0x40000000
#define KERB_KDC_OPTIONS_forwarded         0x20000000
#define KERB_KDC_OPTIONS_proxiable         0x10000000
#define KERB_KDC_OPTIONS_renewable         0x00800000
#define KERB_KDC_OPTIONS_renewable_ok      0x00000010
#define KERB_KDC_OPTIONS_enc_tkt_in_skey   0x00000008
#define KERB_KDC_OPTIONS_name_canonicalize 0x00010000


typedef enum {
    TS_PDU_TsPasswordCreds = 0,
    TS_PDU_TsSmartCardCreds,
    TS_PDU_TsCredentials,
    TS_PDU_TsRequest,
    TS_PDU_TsRemoteGuardCreds,
    TS_PDU_TsRemoteGuardInnerPacket
} TS_ASN1_PDU;

typedef enum {
    SPNEGO_PDU_SavedMechTypeList = 0,
    SPNEGO_PDU_NegotiationToken,
    SPNEGO_PDU_InitialNegToken
} SPNEGO_ASN1_PDU;

typedef enum {
    GSSAPI_PDU_InitialContextToken = 0
} GSSAPI_ASN1_PDU;

typedef enum {
    KERB_PDU_KerbPreauthDataList = 12,
    KERB_PDU_KerbEncryptedTimestamp = 13,
    KERB_PDU_KerbEtypeInfo2 = 15,
    KERB_PDU_KerbEncryptedData = 16,
    KERB_PDU_KerbApRequest = 23,
    KERB_PDU_KerbAuthenticator = 24,
    KERB_PDU_KerbApReply = 25,
    KERB_PDU_KerbEncryptedApReply = 26,
    KERB_PDU_KerbError = 33,
    KERB_PDU_KerbPaPacRequest = 39,
    KERB_PDU_KerbTgtRequest = 76,
    KERB_PDU_KerbTgtReply = 77,
    KERB_PDU_KerbEncryptedTicket = 79,
    KERB_PDU_KerbAsReply = 82,
    KERB_PDU_KerbEncryptedAsReply = 84,
    KERB_PDU_KerbAsRequest = 97,
    KERB_PDU_KerbTgsRequest = 98
} KERB_ASN1_PDU;


//key usage enum 
typedef enum _KERB_KEY_USAGE {
    KU_AsReqPaEncTimestamp             = 1,
    KU_AsRepTgsRep                     = 2,
    KU_AsRepEncryptedPart              = 3,
    KU_TgsReqEncAuthorizationData      = 4,
    KU_TgsReqEncAuthorizationDataSubKey= 5,
    KU_TgsReqPaAuthenticatorChecksum   = 6,
    KU_TgsReqPaAuthenticator           = 7,
    KU_TgsRepEncryptedPart             = 8,
    KU_TgsRepEncryptedPartSubkey       = 9,
    KU_ApReqAuthenticatorChecksum      = 10,
    KU_ApReqAuthenticator              = 11,
    KU_ApRepEncryptedPart              = 12,
    KU_KrbPrivEncryptedPart            = 13,
    KU_KrbCredEncryptedPart            = 14,
    KU_KrbSafeChecksum                 = 15,
    KU_KrbNonKERBSalt                  = 16,
    KU_KrbNonKeyChecksumSalt           = 17,
    KU_KgUsageAcceptorSeal             = 22,
    KU_KgUsageAcceptorSign             = 23,
    KU_KgUsageInitiatorSeal            = 24,
    KU_KgUsageInitiatorSign            = 25,
} KERB_KEY_USAGE;

//checksum type enum
typedef enum _KERB_CTYPE {
    CTYPE_None                      = 0,
    CTYPE_KERB_crc32                = 1,
    CTYPE_md4                       = 2,
    CTYPE_des_mac_1510              = 4,
    CTYPE_des_mac_k                 = 5,
    CTYPE_md5                       = 7,
    CTYPE_hmac_sha_96_aes128        = 15,
    CTYPE_hmac_sha_96_aes256        = 16,
    CTYPE_sha                       = 0xffffff7d,
    CTYPE_crc32                     = 0xffffff7c,
    CTYPE_des_mac                   = 0xffffff7b,
    CTYPE_des_mac_md5               = 0xffffff7a,
    CTYPE_md25                      = 0xffffff79,
    CTYPE_md5_hmac                  = 0xffffff77,
    CTYPE_hmac_md5                  = 0xffffff76,
    CTYPE_hmac_sha_96_aes128_ki     = 0xffffff6a,
    CTYPE_hmac_sha_96_aes256_ki     = 0xffffff69,
} KERB_CTYPE;

//encryption type enum
typedef enum _KERB_ETYPE {
    ETYPE_None         = 0,
    ETYPE_des_crc32    = 1,
    ETYPE_des_md5      = 3,
    ETYPE_aes128       = 17,
    ETYPE_aes256       = 18,
    ETYPE_rc4_hmac     = 23,
    ETYPE_rc4_hmac_exp = 24,
    ETYPE_rc4_md4      = 0xffffff80,
    ETYPE_des_plain    = 0xffffff7c,
    ETYPE_rc4_hmac_old = 0xffffff7b,
    ETYPE_rc4_plain_old= 0xffffff7a,
    ETYPE_rc4_hmac_old_exp = 0xffffff79,
    ETYPE_rc4_plain_old_exp = 0xffffff78,
    ETYPE_rc4_plain    = 0xffffff74,
    ETYPE_rc4_plain_exp= 0xffffff73,
    ETYPE_aes128_plain = 0xffffff6c,
    ETYPE_aes256_plain = 0xffffff6b,
} KERB_ETYPE;

//GSS token flags
#define GSS_FLAG_SENT_BY_ACCEPTOR  0x01
#define GSS_FLAG_SEALED            0x02
#define GSS_FLAG_ACCEPTOR_SUBKEY   0x04

//GSS token IDs
#define KERB_GSS_MIC_TOKEN   0x0404
#define KERB_GSS_WRAP_TOKEN  0x0504  // 05 04 on wire

//GSS wrap header (16 bytes)
#pragma pack(push, 1)
typedef struct _KERB_GSS_SIGNATURE_HEADER {
    uint16_t TokenId;            // 0x0504 for wrap
    uint8_t  Flags;
    uint8_t  Filler;             // 0xFF
    uint16_t ExtraCount;         //bE
    uint16_t RightRotationCount; //bE
    uint64_t SequenceNumber;     //bE
} KERB_GSS_SIGNATURE_HEADER;
#pragma pack(pop)

//GSS seal signature (60 bytes header)
#pragma pack(push, 1)
typedef struct _KERB_GSS_SEAL_SIGNATURE {
    KERB_GSS_SIGNATURE_HEADER Header;  // 16 bytes
    uint8_t EncryptedHeader[16];       // 16 bytes
    uint8_t Checksum[12];              // 12 bytes
    uint8_t Confounder[16];            // 16 bytes
} KERB_GSS_SEAL_SIGNATURE;
#pragma pack(pop)

// cryptdll checksum types
#ifndef KERB_CHECKSUM_HMAC_SHA1_96_AES128
#define KERB_CHECKSUM_HMAC_SHA1_96_AES128 0x0f
#endif
#ifndef KERB_CHECKSUM_HMAC_SHA1_96_AES256
#define KERB_CHECKSUM_HMAC_SHA1_96_AES256 0x10
#endif
#ifndef KERB_CHECKSUM_HMAC_MD5
#define KERB_CHECKSUM_HMAC_MD5            (-138)
#endif

//key usage constants
#define KU_AP_REQ_AUTHENTICATOR     11
#define KU_AP_REP_ENCRYPTED_PART    12
#define KU_GSS_SUBKEY_INITIATOR     22
#define KU_GSS_SUBKEY_ACCEPTOR      23
#define KU_ACCEPTOR_SEAL            22
#define KU_ACCEPTOR_SIGN            23
#define KU_INITIATOR_SEAL           24
#define KU_INITIATOR_SIGN           25

// cryptdll structures 
#pragma pack(push, 1)
typedef struct _KERB_ECRYPT {
    int32_t EncryptionType;
    uint32_t BlockSize;
    int32_t ExportableEncryptionType;
    uint32_t KeySize;
    uint32_t HeaderSize;
    uint32_t PreferredCheckSum;
    uint32_t Attributes;
    wchar_t* Name;
    void* Initialize;
    void* Encrypt;
    void* Decrypt;
    void* Finish;
    void* HashPassword;
    void* RandomKey;
    void* Control;
    void* unk0_null;
    void* unk1_null;
    void* unk2_null;
    //padding to 128 bytes total
    uint8_t padding[128 - 10*sizeof(void*) - 4*sizeof(uint32_t) - 2*sizeof(int32_t)];
} KERB_ECRYPT;
#pragma pack(pop)

//note: Natural alignment (not pack 1) - pointers at 8-byte offsets on x64
typedef struct _KERB_CHECKSUM_ENGINE {
    int32_t CheckSumType;       // offset 0
    uint32_t CheckSumSize;      // offset 4
    uint32_t Attributes;        // offset 8
    uint32_t _padding;          // offset 12 - align next pointer to 16
    void* Initialize;           // offset 16
    void* Sum;                  // offset 24
    void* Finalize;             // offset 32
    void* Finish;               // offset 40
    void* InitializeEx;         // offset 48
    void* InitializeEx2;        // offset 56
} KERB_CHECKSUM_ENGINE;

//function pointer types for cryptdll
typedef NTSTATUS (NTAPI* PFN_CD_LOCATE_CSYSTEM)(int32_t etype, KERB_ECRYPT** ppCSystem);
typedef NTSTATUS (NTAPI* PFN_CD_LOCATE_CHECKSUM)(int32_t ctype, KERB_CHECKSUM_ENGINE** ppCheckSum);


typedef struct {
    ULONG cbBuffer;
    ULONG BufferType;
    PVOID pvBuffer;
} DGB_SEC_BUFFER;

typedef struct {
    ULONG cBuffers;
    ULONG ulVersion;
    DGB_SEC_BUFFER* pBuffers;
} DGB_SEC_BUFFER_DESC;

#define DGB_SECBUFFER_TOKEN 2

typedef struct {
    uint8_t session_key[32];
    uint32_t session_key_len;
    int32_t session_etype;

    uint8_t acceptor_subkey[32];
    uint32_t acceptor_subkey_len;
    int32_t acceptor_etype;

    uint32_t seq_num_local;
    uint32_t seq_num_remote;

    DGB_BUFFER mic_base_der;
    DGB_BUFFER ticket_der;
} DGB_SESSION_STATE;

#endif //dG_TYPES_H
