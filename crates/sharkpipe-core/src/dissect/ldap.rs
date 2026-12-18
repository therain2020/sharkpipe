//! LDAP (RFC 4511) stream dissection — driven by an embedded ASN.1 module.
//!
//! Each LDAPMessage on TCP is a self-delimiting BER `SEQUENCE`. The module
//! text below is parsed once by [`crate::asn1`] into a schema, then every
//! message is decoded with the generic BER named decoder: the resulting
//! `LDAPMessage.*` named fields are mapped onto the `ldap.*` field contract
//! (`ldap.message_id`, `ldap.protocol_op`, `ldap.version`, `ldap.name`,
//! `ldap.base_object`, `ldap.result_code`).
//!
//! One `StreamEvent` (protocol `ldap`, reassembled layer) is emitted per
//! complete message on the frame where the message completes. Malformed or
//! truncated data produces an expert Note on the last frame of that direction
//! and stops parsing that direction (never panics).

use crate::asn1::{Module, Value};
use crate::dissect::ber;
use crate::stream::{ByteStream, StreamEvent};
use crate::types::{FieldValue, Severity};
use std::sync::OnceLock;

const PROTO: &str = "ldap";
const NAME: &str = "Lightweight Directory Access Protocol";

/// Embedded ASN.1 module (RFC 4511 subset) that drives the dissector.
pub const LDAP_MODULE_TEXT: &str = r#"
LDAP DEFINITIONS IMPLICIT TAGS ::= BEGIN

-- RFC 4511 message envelope
LDAPMessage ::= SEQUENCE {
    messageID MessageID,
    protocolOp CHOICE {
        bindRequest BindRequest,
        bindResponse BindResponse,
        unbindRequest UnbindRequest,
        searchRequest SearchRequest,
        searchResEntry SearchResultEntry,
        searchResDone SearchResultDone,
        modifyRequest ModifyRequest,
        modifyResponse ModifyResponse,
        addRequest AddRequest,
        addResponse AddResponse,
        delRequest DelRequest,
        delResponse DelResponse,
        modDNRequest ModifyDNRequest,
        modDNResponse ModifyDNResponse,
        compareRequest CompareRequest,
        compareResponse CompareResponse,
        abandonRequest AbandonRequest,
        extendedReq ExtendedRequest,
        extendedResp ExtendedResponse
    },
    controls [0] Controls OPTIONAL
}

MessageID ::= INTEGER (0 .. maxInt)
LDAPString ::= OCTET STRING
LDAPDN ::= LDAPString
RelativeLDAPDN ::= LDAPDN
LDAPOID ::= OCTET STRING
AttributeDescription ::= LDAPString
AttributeValue ::= OCTET STRING
AssertionValue ::= OCTET STRING
MatchingRuleId ::= LDAPString
URI ::= LDAPString

ResultCode ::= ENUMERATED {
    success (0), operationsError (1), protocolError (2), timeLimitExceeded (3),
    sizeLimitExceeded (4), compareFalse (5), compareTrue (6),
    authMethodNotSupported (7), strongerAuthRequired (8), referral (10),
    adminLimitExceeded (11), unavailableCriticalExtension (12),
    confidentialityRequired (13), saslBindInProgress (14),
    noSuchAttribute (16), undefinedAttributeType (17), inappropriateMatching (18),
    constraintViolation (19), attributeOrValueExists (20),
    invalidAttributeSyntax (21), noSuchObject (32), aliasProblem (33),
    invalidDNSyntax (34), aliasDereferencingProblem (36),
    inappropriateAuthentication (48), invalidCredentials (49),
    insufficientAccessRights (50), busy (51), unavailable (52),
    unwillingToPerform (53), loopDetect (54), namingViolation (64),
    objectClassViolation (65), notAllowedOnNonLeaf (66), notAllowedOnRDN (67),
    entryAlreadyExists (68), objectClassModsProhibited (69),
    affectsMultipleDSAs (71), other (80)
}

LDAPResult ::= SEQUENCE {
    resultCode ResultCode,
    matchedDN LDAPDN,
    diagnosticMessage LDAPString,
    referral [3] Referral OPTIONAL
}

Referral ::= SEQUENCE OF URI

BindRequest ::= [APPLICATION 0] SEQUENCE {
    version INTEGER (1 .. 127),
    name LDAPDN,
    authentication AuthenticationChoice
}

AuthenticationChoice ::= CHOICE {
    simple [0] OCTET STRING,
    sasl [3] SaslCredentials
}

SaslCredentials ::= SEQUENCE {
    mechanism LDAPString,
    credentials OCTET STRING OPTIONAL
}

BindResponse ::= [APPLICATION 1] SEQUENCE {
    resultCode ResultCode,
    matchedDN LDAPDN,
    diagnosticMessage LDAPString,
    referral [3] Referral OPTIONAL,
    serverSaslCreds [7] OCTET STRING OPTIONAL
}

UnbindRequest ::= [APPLICATION 2] NULL

SearchRequest ::= [APPLICATION 3] SEQUENCE {
    baseObject LDAPDN,
    scope ENUMERATED { baseObject (0), singleLevel (1), wholeSubtree (2) },
    derefAliases ENUMERATED {
        neverDerefAliases (0), derefInSearching (1),
        derefFindingBaseObj (2), derefAlways (3)
    },
    sizeLimit INTEGER (0 .. maxInt),
    timeLimit INTEGER (0 .. maxInt),
    typesOnly BOOLEAN,
    filter Filter,
    attributes AttributeSelection
}

AttributeSelection ::= SEQUENCE OF LDAPString

Filter ::= CHOICE {
    and [0] SET OF Filter,
    or [1] SET OF Filter,
    not [2] Filter,
    equalityMatch [3] AttributeValueAssertion,
    substrings [4] SubstringFilter,
    greaterOrEqual [5] AttributeValueAssertion,
    lessOrEqual [6] AttributeValueAssertion,
    present [7] AttributeDescription,
    approxMatch [8] AttributeValueAssertion,
    extensibleMatch [9] MatchingRuleAssertion
}

AttributeValueAssertion ::= SEQUENCE {
    attributeDesc AttributeDescription,
    assertionValue AssertionValue
}

SubstringFilter ::= SEQUENCE {
    type AttributeDescription,
    substrings SEQUENCE OF Substring
}

Substring ::= SEQUENCE {
    initial [0] AssertionValue OPTIONAL,
    any [1] AssertionValue OPTIONAL,
    final [2] AssertionValue OPTIONAL
}

MatchingRuleAssertion ::= SEQUENCE {
    matchingRule [1] MatchingRuleId OPTIONAL,
    type [2] AttributeDescription OPTIONAL,
    matchValue [3] AssertionValue,
    dnAttributes [4] BOOLEAN DEFAULT FALSE
}

SearchResultEntry ::= [APPLICATION 4] SEQUENCE {
    objectName LDAPDN,
    attributes PartialAttributeList
}

PartialAttributeList ::= SEQUENCE OF PartialAttribute

PartialAttribute ::= SEQUENCE {
    type AttributeDescription,
    vals SET OF AttributeValue
}

SearchResultDone ::= [APPLICATION 5] LDAPResult

ModifyRequest ::= [APPLICATION 6] SEQUENCE {
    object LDAPDN,
    changes SEQUENCE OF Change
}

Change ::= SEQUENCE {
    operation ENUMERATED { add (0), delete (1), replace (2) },
    modification PartialAttribute
}

ModifyResponse ::= [APPLICATION 7] LDAPResult

AddRequest ::= [APPLICATION 8] SEQUENCE {
    entry LDAPDN,
    attributes PartialAttributeList
}

AddResponse ::= [APPLICATION 9] LDAPResult

DelRequest ::= [APPLICATION 10] LDAPDN

DelResponse ::= [APPLICATION 11] LDAPResult

ModifyDNRequest ::= [APPLICATION 12] SEQUENCE {
    entry LDAPDN,
    newrdn RelativeLDAPDN,
    deleteoldrdn BOOLEAN,
    newSuperior [0] LDAPDN OPTIONAL
}

ModifyDNResponse ::= [APPLICATION 13] LDAPResult

CompareRequest ::= [APPLICATION 14] SEQUENCE {
    entry LDAPDN,
    ava AttributeValueAssertion
}

CompareResponse ::= [APPLICATION 15] LDAPResult

AbandonRequest ::= [APPLICATION 16] MessageID

ExtendedRequest ::= [APPLICATION 23] SEQUENCE {
    requestName [0] LDAPOID,
    requestValue [1] OCTET STRING OPTIONAL
}

ExtendedResponse ::= [APPLICATION 24] SEQUENCE {
    resultCode ResultCode,
    matchedDN LDAPDN,
    diagnosticMessage LDAPString,
    referral [3] Referral OPTIONAL,
    responseName [10] LDAPOID OPTIONAL,
    responseValue [11] OCTET STRING OPTIONAL
}

Controls ::= SEQUENCE OF Control

Control ::= SEQUENCE {
    controlType LDAPOID,
    criticality BOOLEAN DEFAULT FALSE,
    controlValue OCTET STRING OPTIONAL
}

END
"#;

/// Parsed schema for [`LDAP_MODULE_TEXT`], built once.
fn schema() -> &'static Module {
    static MODULE: OnceLock<Module> = OnceLock::new();
    MODULE.get_or_init(|| {
        Module::parse(LDAP_MODULE_TEXT).expect("embedded LDAP ASN.1 module must parse")
    })
}

pub fn dissect_stream(c2s: &ByteStream, s2c: &ByteStream, out: &mut Vec<StreamEvent>) {
    dissect_direction(c2s, out);
    dissect_direction(s2c, out);
}

fn note_event(stream: &ByteStream, msg: &str, out: &mut Vec<StreamEvent>) {
    let Some(frame) = stream.completing_frame(stream.len()) else {
        return;
    };
    let mut ev = StreamEvent::new(frame, PROTO, NAME);
    ev.expert(Severity::Note, "Malformed", msg);
    ev.set_info("Malformed LDAP message");
    out.push(ev);
}

fn octets_to_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn dissect_direction(stream: &ByteStream, out: &mut Vec<StreamEvent>) {
    let b = &stream.bytes;
    let schema = schema();
    let mut pos = 0usize;
    while pos < b.len() {
        let Some(tlv) = ber::parse_tlv(&b[pos..]) else {
            note_event(stream, "LDAP message is truncated or malformed BER", out);
            return;
        };
        if !tlv.is_universal(ber::TAG_SEQUENCE) || !tlv.tag.constructed {
            note_event(stream, "LDAP message is not a BER SEQUENCE", out);
            return;
        }
        let end = pos + tlv.encoded_len;
        let decoded = match schema.decode_tlv("LDAPMessage", &tlv) {
            Ok(d) => d,
            Err(_) => {
                note_event(stream, "LDAP message does not match the ASN.1 schema", out);
                return;
            }
        };
        let Some(frame) = stream.completing_frame(end) else {
            return;
        };
        let mut ev = StreamEvent::new(frame, PROTO, NAME);

        let mut message_id: Option<u64> = None;
        let mut op: Option<String> = None;
        for d in &decoded {
            if d.path == "LDAPMessage.messageID" {
                if let Value::Int(v) = d.value {
                    if let Ok(id) = u64::try_from(v) {
                        message_id = Some(id);
                    }
                }
            } else if d.path == "LDAPMessage.protocolOp" {
                if let Value::Choice(name) = &d.value {
                    op = Some(name.clone());
                }
            }
        }

        if let Some(id) = message_id {
            ev.field(
                "ldap.message_id",
                "Message ID",
                FieldValue::U64(id),
                id.to_string(),
            );
        }
        if let Some(opname) = &op {
            ev.field(
                "ldap.protocol_op",
                "Protocol Op",
                FieldValue::Str(opname.clone()),
                opname.clone(),
            );
        }

        if let Some(opname) = &op {
            let prefix = format!("LDAPMessage.protocolOp.{}", opname);
            let lookup = |leaf: &str, want: fn(&Value) -> Option<()>| -> Option<Value> {
                let want_path = format!("{}.{}", prefix, leaf);
                decoded
                    .iter()
                    .find(|d| d.path == want_path)
                    .filter(|d| want(&d.value).is_some())
                    .map(|d| d.value.clone())
            };

            let mut version: Option<u64> = None;
            let mut name: Option<String> = None;
            let mut base_object: Option<String> = None;
            let mut result_code: Option<u64> = None;

            if opname == "bindRequest" {
                if let Some(Value::Int(v)) = lookup("version", |v| match v {
                    Value::Int(_) => Some(()),
                    _ => None,
                }) {
                    if let Ok(v) = u64::try_from(v) {
                        version = Some(v);
                    }
                }
                if let Some(Value::Octets(bytes)) = lookup("name", |v| match v {
                    Value::Octets(_) => Some(()),
                    _ => None,
                }) {
                    name = Some(octets_to_string(&bytes));
                }
            } else if opname == "searchRequest" {
                if let Some(Value::Octets(bytes)) = lookup("baseObject", |v| match v {
                    Value::Octets(_) => Some(()),
                    _ => None,
                }) {
                    base_object = Some(octets_to_string(&bytes));
                }
            }
            // Any response carrying an LDAPResult emits resultCode.
            if let Some(Value::Int(v)) = lookup("resultCode", |v| match v {
                Value::Int(_) => Some(()),
                _ => None,
            }) {
                if let Ok(v) = u64::try_from(v) {
                    result_code = Some(v);
                }
            }

            if let Some(v) = version {
                ev.field("ldap.version", "Version", FieldValue::U64(v), v.to_string());
            }
            if let Some(n) = name {
                ev.field(
                    "ldap.name",
                    "Bind Name",
                    FieldValue::Str(n.clone()),
                    n,
                );
            }
            if let Some(base) = base_object {
                ev.field(
                    "ldap.base_object",
                    "Base Object",
                    FieldValue::Str(base.clone()),
                    base,
                );
            }
            if let Some(rc) = result_code {
                ev.field(
                    "ldap.result_code",
                    "Result Code",
                    FieldValue::U64(rc),
                    rc.to_string(),
                );
            }
        }

        let mut info = op.unwrap_or_else(|| "LDAPMessage".to_string());
        if let Some(id) = message_id {
            info.push_str(&format!(" messageID={}", id));
        }
        if ev.layer.fields.iter().any(|f| f.name == "ldap.result_code") {
            if let Some(f) = ev.layer.fields.iter().find(|f| f.name == "ldap.result_code") {
                info.push_str(&format!(" resultCode={}", f.display));
            }
        }
        ev.set_info(info);
        out.push(ev);
        pos = end;
    }
}
