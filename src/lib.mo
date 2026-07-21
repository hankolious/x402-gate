/// X402 — x402-Protokoll-Kern fuer Motoko-Canister (Library-Form).
///
/// Enthaelt alles Zustandslose: PaymentRequirements-JSON, Base64, Hex,
/// EIP-712/EIP-3009-Verifikation (in-canister Signatur-Recovery), ERC-20-Calldata.
/// Der einbettende Actor liefert State (payTo, Preise, Receipts) und Outcalls.
///
/// Geplante mops-Publikation: `mops add x402-gate`, dann
///   import X402 "mo:x402-gate";

import Array "mo:base/Array";
import Blob "mo:base/Blob";
import Buffer "mo:base/Buffer";
import Char "mo:base/Char";
import Debug "mo:base/Debug";
import Iter "mo:base/Iter";
import Nat "mo:base/Nat";
import Nat8 "mo:base/Nat8";
import Nat32 "mo:base/Nat32";
import Nat64 "mo:base/Nat64";
import Text "mo:base/Text";
import Sha3 "mo:sha3";
import PublicKey "mo:libsecp256k1/PublicKey";
import Ecdsa "mo:libsecp256k1/Ecdsa";
import Message "mo:libsecp256k1/Message";
import Signature "mo:libsecp256k1/Signature";
import RecoveryId "mo:libsecp256k1/RecoveryId";
import Ecmult "mo:libsecp256k1/core/ecmult";

module {

  /// Netzwerk/Asset-Konfiguration. assetName/assetVersion muessen zur
  /// EIP-712-Domain des Tokens passen (USDC: "USDC"/"2") und identisch in
  /// requirements.extra ausgeliefert werden.
  public type Config = {
    network : Text; //  x402-Netzwerk-ID, z.B. "base-sepolia"
    chainId : Nat64; // 84532 fuer Base Sepolia
    asset : Text; //    Token-Contract, lowercase 0x-hex
    assetName : Text;
    assetVersion : Text;
    payTo : Text; //    Empfaenger (Threshold-Adresse), lowercase 0x-hex
  };

  // ---- Hex ----
  func hexChar(n : Nat) : Char {
    Char.fromNat32(Nat32.fromNat(if (n < 10) { 48 + n } else { 87 + n }));
  };

  /// Bytes as lowercase hex, no 0x prefix.
  public func hex(bytes : [Nat8]) : Text {
    var t = "";
    for (b in bytes.vals()) {
      t #= Text.fromChar(hexChar(Nat8.toNat(b) / 16)) # Text.fromChar(hexChar(Nat8.toNat(b) % 16));
    };
    t;
  };

  /// A Nat as hex digits, no 0x prefix.
  public func natToHex(n : Nat) : Text {
    if (n == 0) return "0";
    var t = "";
    var v = n;
    while (v > 0) { t := Text.fromChar(hexChar(v % 16)) # t; v /= 16 };
    t;
  };

  /// One hex character to its value 0 to 15.
  public func hexVal(c : Char) : Nat {
    let n = Nat32.toNat(Char.toNat32(c));
    if (n >= 48 and n <= 57) { n - 48 } else if (n >= 97 and n <= 102) { n - 87 } else if (n >= 65 and n <= 70) { n - 55 } else 0;
  };

  /// Hex digits to a Nat.
  public func hexToNat(h : Text) : Nat {
    var v = 0;
    for (c in h.chars()) { v := v * 16 + hexVal(c) };
    v;
  };

  /// True when every character is a hex digit.
  public func isHex(t : Text) : Bool {
    for (c in t.chars()) {
      let n = Char.toNat32(c);
      if (not ((n >= 48 and n <= 57) or (n >= 97 and n <= 102) or (n >= 65 and n <= 70))) return false;
    };
    true;
  };

  /// True for a 0x prefixed 20 byte hex address.
  public func validAddress(a : Text) : Bool {
    a.size() == 42 and Text.startsWith(a, #text "0x") and isHex(Text.trimStart(a, #text "0x"));
  };

  /// Left pads a hex string with zeros to 64 characters, one 32 byte word.
  public func pad64(h : Text) : Text {
    var t = h;
    while (t.size() < 64) { t := "0" # t };
    t;
  };

  /// Hex digits to bytes. Expects an even length and no 0x prefix.
  public func hexToBytes(h : Text) : [Nat8] {
    let cs = Text.toArray(h);
    Array.tabulate<Nat8>(cs.size() / 2, func i = Nat8.fromNat(hexVal(cs[i * 2]) * 16 + hexVal(cs[i * 2 + 1])));
  };

  /// Obergrenze fuer uint256-Felder. word(n) kodiert nur n mod 2^256, deshalb muessen
  /// numerische Felder vor Vergleich/Hash hierauf begrenzt werden (siehe verifyPayment).
  public let UINT256_MAX : Nat = 115792089237316195423570985008687907853269984665640564039457584007913129639936;

  /// uint256 big-endian, 32 Bytes
  public func word(n : Nat) : [Nat8] {
    Array.tabulate<Nat8>(32, func i = Nat8.fromNat((n / (256 ** (31 - i : Nat))) % 256));
  };

  /// 0x-Hex (Adresse/uint) -> 32-Byte-Wort, links mit Nullen gefuellt
  public func hexWord(h : Text) : [Nat8] {
    hexToBytes(pad64(Text.toLowercase(Text.trimStart(h, #text "0x"))));
  };

  /// A decimal string to a Nat.
  public func decToNat(t : Text) : Nat {
    var v = 0;
    for (c in t.chars()) {
      let d = Nat32.toNat(Char.toNat32(c));
      if (d < 48 or d > 57) return 0;
      v := v * 10 + (d - 48);
    };
    v;
  };

  // ---- Keccak / Adressen ----
  /// keccak256 of the bytes, 32 bytes out.
  public func keccak(bytes : [Nat8]) : [Nat8] {
    let k = Sha3.Keccak(256);
    k.update(bytes);
    k.finalize();
  };

  /// The UTF-8 bytes of the text.
  public func utf8(t : Text) : [Nat8] { Blob.toArray(Text.encodeUtf8(t)) };

  /// Pubkey -> Ethereum/Base-Adresse: keccak256(x ++ y), letzte 20 Bytes
  public func ethAddressFromPub(pub : PublicKey.PublicKey) : Text {
    let uncompressed = pub.serialize(); // 65 Bytes, [0] = 0x04
    "0x" # hex(Array.subArray(keccak(Array.subArray(uncompressed, 1, 64)), 12, 20));
  };

  /// The Ethereum address for a compressed SEC1 public key.
  public func ethAddress(compressed : [Nat8]) : Text {
    switch (PublicKey.parse_compressed(compressed)) {
      case (#ok(p)) ethAddressFromPub(p);
      case (#err(_)) Debug.trap("invalid secp256k1 public key");
    };
  };

  /// Signierer-Adresse aus 32-Byte-Digest + 65-Byte-Recoverable-Signatur (r‖s‖v).
  /// Fuer die Verifikation signierter Gratis-Crawler (z.B. GEO Engine).
  public func recoverEthAddress(digest : [Nat8], sig : [Nat8], ctx : Ecmult.ECMultContext) : ?Text {
    if (sig.size() != 65 or digest.size() != 32) return null;
    let v = sig[64];
    let recid = switch (if (v >= 27) RecoveryId.parse_rpc(v) else RecoveryId.parse(v)) {
      case (#ok(r)) r;
      case (#err(_)) return null;
    };
    let rs = switch (Signature.parse_standard(Array.subArray(sig, 0, 64))) {
      case (#ok(s)) s;
      case (#err(_)) return null;
    };
    switch (Ecdsa.recover_with_context(Message.parse(digest), rs, recid, ctx)) {
      case (#ok(pk)) ?ethAddressFromPub(pk);
      case (#err(_)) null;
    };
  };

  // ---- Base64 (X-PAYMENT rein, X-PAYMENT-RESPONSE raus) ----
  func b64Val(c : Char) : ?Nat32 {
    let n = Char.toNat32(c);
    if (n >= 65 and n <= 90) return ?(n - 65);
    if (n >= 97 and n <= 122) return ?(n - 71);
    if (n >= 48 and n <= 57) return ?(n + 4);
    if (c == '+' or c == '-') return ?62;
    if (c == '/' or c == '_') return ?63;
    null;
  };

  /// Decodes base64, standard or url safe, to bytes. Null on bad input.
  public func b64Decode(t : Text) : ?Blob {
    let out = Buffer.Buffer<Nat8>(t.size() * 3 / 4);
    var acc : Nat32 = 0;
    var bits : Nat32 = 0;
    for (c in t.chars()) {
      if (c != '=') {
        switch (b64Val(c)) {
          case null { return null };
          case (?v) {
            acc := (acc << 6) | v;
            bits += 6;
            if (bits >= 8) {
              bits -= 8;
              out.add(Nat8.fromNat(Nat32.toNat((acc >> bits) & 0xFF)));
            };
          };
        };
      };
    };
    ?Blob.fromArray(Buffer.toArray(out));
  };

  func b64Char(n : Nat) : Char {
    Char.fromNat32(Nat32.fromNat(
      if (n < 26) { 65 + n } else if (n < 52) { 71 + n } else if (n < 62) { n - 4 } else if (n == 62) { 43 } else { 47 }
    ));
  };

  /// Encodes bytes as standard base64. Used for the X-PAYMENT-RESPONSE header.
  public func b64Encode(blob : Blob) : Text {
    let arr = Blob.toArray(blob);
    var t = "";
    var i = 0;
    while (i < arr.size()) {
      let b1 = if (i + 1 < arr.size()) Nat8.toNat(arr[i + 1]) else 0;
      let b2 = if (i + 2 < arr.size()) Nat8.toNat(arr[i + 2]) else 0;
      let n = Nat8.toNat(arr[i]) * 65536 + b1 * 256 + b2;
      t #= Text.fromChar(b64Char(n / 262144)) # Text.fromChar(b64Char(n / 4096 % 64));
      t #= if (i + 1 < arr.size()) Text.fromChar(b64Char(n / 64 % 64)) else "=";
      t #= if (i + 2 < arr.size()) Text.fromChar(b64Char(n % 64)) else "=";
      i += 3;
    };
    t;
  };

  // ---- JSON-Minimalwerkzeug ----
  // ponytail: String-Match statt JSON-Parser; JSON-Lib ziehen wenn Antworten komplexer werden
  /// True when the flat JSON text carries the given key set to true.
  public func jsonHasTrue(json : Text, key : Text) : Bool {
    Text.contains(Text.replace(json, #text " ", ""), #text ("\"" # key # "\":true"));
  };

  /// The string value for a key in flat JSON, empty when the key is absent.
  public func jsonStr(json : Text, key : Text) : Text {
    let squashed = Text.replace(json, #text " ", "");
    let parts = Iter.toArray(Text.split(squashed, #text ("\"" # key # "\":\"")));
    if (parts.size() < 2) return "";
    switch (Text.split(parts[1], #char '\"').next()) { case (?v) v; case null "" };
  };

  /// Fremdtext, der in einen JSON-String eingebettet wird: Quotes/Backslashes raus
  public func sanitize(t : Text) : Text {
    Text.replace(Text.replace(Text.replace(t, #text "\\", ""), #text "\"", "'"), #text "\n", " ");
  };

  // ---- x402 PaymentRequirements (v1, scheme "exact") ----
  /// One x402 accepts entry as JSON, ready to drop into your 402 response.
  public func requirementsJson(cfg : Config, resource : Text, description : Text, mimeType : Text, price : Nat) : Text {
    "{\"scheme\":\"exact\",\"network\":\"" # cfg.network # "\""
    # ",\"maxAmountRequired\":\"" # Nat.toText(price) # "\""
    # ",\"resource\":\"" # resource # "\""
    # ",\"description\":\"" # description # "\""
    # ",\"mimeType\":\"" # mimeType # "\""
    # ",\"payTo\":\"" # cfg.payTo # "\""
    # ",\"maxTimeoutSeconds\":300"
    # ",\"asset\":\"" # cfg.asset # "\""
    # ",\"extra\":{\"name\":\"" # cfg.assetName # "\",\"version\":\"" # cfg.assetVersion # "\"}}";
  };

  /// A full x402 402 body: the error text and the accepts array.
  public func errorBody(err : Text, requirementsArray : Text) : Text {
    "{\"x402Version\":1,\"error\":\"" # err # "\",\"accepts\":[" # requirementsArray # "]}";
  };

  /// The request body for a facilitator POST to /settle.
  public func settleRequestBody(payloadJson : Text, requirementsJson_ : Text) : Text {
    "{\"x402Version\":1,\"paymentPayload\":" # payloadJson # ",\"paymentRequirements\":" # requirementsJson_ # "}";
  };

  // ---- Lokale Zahlungspruefung (EIP-712 / EIP-3009) ----
  // Prueft Format, Zeitfenster, Betrag UND Signatur komplett in-canister.
  // Ungueltiges kostet damit null Cycles fuer Outcalls.
  // ponytail: nur EOA-Signaturen (65 Bytes); ERC-6492-Smart-Wallets ablehnen wir,
  // sonst wuerde der Lange-Signatur-Pfad die lokale Pruefung umgehen.

  /// The EIP-712 domain separator for the asset in the config.
  public func domainSeparator(cfg : Config) : [Nat8] {
    keccak(Array.flatten([
      keccak(utf8("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")),
      keccak(utf8(cfg.assetName)),
      keccak(utf8(cfg.assetVersion)),
      word(Nat64.toNat(cfg.chainId)),
      hexWord(cfg.asset),
    ]));
  };

  /// null = Zahlung lokal verifiziert; ?Text = Ablehnungsgrund.
  /// nowSec: aktuelle Zeit in Sekunden (Time.now()/1e9 des Actors).
  public func verifyPayment(cfg : Config, ctx : Ecmult.ECMultContext, payloadJson : Text, price : Nat, nowSec : Nat) : ?Text {
    let p = Text.toLowercase(Text.replace(payloadJson, #text " ", ""));
    if (not Text.contains(p, #text "\"x402version\":1")) return ?"unsupported x402 version";
    if (not Text.contains(p, #text "\"scheme\":\"exact\"")) return ?"unsupported scheme";
    if (not Text.contains(p, #text ("\"network\":\"" # cfg.network # "\""))) return ?"wrong network";
    let from = jsonStr(p, "from");
    if (not validAddress(from)) return ?"malformed authorization.from";
    if (jsonStr(p, "to") != Text.toLowercase(cfg.payTo)) return ?"authorization.to does not match payTo";
    // KRITISCH: value/validAfter/validBefore werden als unbegrenzte Nat geparst, aber im
    // EIP-712-structHash nur mod 2^256 gebunden (word(n)). Ohne Range-Check koennte ein
    // Angreifer z.B. value = 2^256 setzen (Nat-Vergleich "ausreichend", Hash bindet aber
    // value 0) und mit einer echten 0-Signatur die Bezahlschranke umgehen. Deshalb hart
    // auf den uint256-Bereich einschraenken, BEVOR verglichen oder gehasht wird.
    let value = decToNat(jsonStr(p, "value"));
    if (value >= UINT256_MAX) return ?"value out of uint256 range";
    if (value < price) return ?"payment amount below price";
    let validAfter = decToNat(jsonStr(p, "validafter"));
    let validBefore = decToNat(jsonStr(p, "validbefore"));
    if (validAfter >= UINT256_MAX or validBefore >= UINT256_MAX) return ?"time value out of uint256 range";
    if (nowSec + 5 < validAfter) return ?"authorization not yet valid";
    if (nowSec >= validBefore) return ?"authorization expired";
    let nonce = jsonStr(p, "nonce");
    if (nonce.size() != 66 or not Text.startsWith(nonce, #text "0x") or not isHex(Text.trimStart(nonce, #text "0x"))) {
      return ?"malformed nonce";
    };
    let sig = jsonStr(p, "signature");
    if (sig.size() != 132 or not Text.startsWith(sig, #text "0x") or not isHex(Text.trimStart(sig, #text "0x"))) {
      return ?"malformed signature (only 65-byte EOA signatures supported)";
    };

    let structHash = keccak(Array.flatten([
      keccak(utf8("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)")),
      hexWord(from),
      hexWord(cfg.payTo),
      word(value),
      word(validAfter),
      word(validBefore),
      hexToBytes(Text.trimStart(nonce, #text "0x")),
    ]));
    let digest = keccak(Array.flatten([([0x19, 0x01] : [Nat8]), domainSeparator(cfg), structHash]));

    let sigBytes = hexToBytes(Text.trimStart(sig, #text "0x"));
    let v = sigBytes[64];
    let recid = switch (if (v >= 27) RecoveryId.parse_rpc(v) else RecoveryId.parse(v)) {
      case (#ok(r)) r;
      case (#err(_)) return ?"invalid signature (v)";
    };
    let rs = switch (Signature.parse_standard(Array.subArray(sigBytes, 0, 64))) {
      case (#ok(s)) s;
      case (#err(_)) return ?"invalid signature (r/s)";
    };
    let recovered = switch (Ecdsa.recover_with_context(Message.parse(digest), rs, recid, ctx)) {
      case (#ok(pk)) pk;
      case (#err(_)) return ?"invalid signature (recovery failed)";
    };
    if (ethAddressFromPub(recovered) != from) return ?"invalid signature (signer mismatch)";
    null;
  };

  /// Nonce aus einem (lowercased/squashed egal) Payload ziehen — Schluessel fuer Receipts.
  public func paymentNonce(payloadJson : Text) : Text {
    jsonStr(Text.toLowercase(Text.replace(payloadJson, #text " ", "")), "nonce");
  };

  // ---- EVM-Hilfen (Withdraw) ----
  /// ERC-20 transfer(address,uint256) Calldata.
  /// (Selbst gebaut: Transfer.getTransferERC20Data in evm-txs 0.1.3 padded den Betrag
  /// auf 256 statt 64 Hex-Zeichen — kaputtes ABI, Betrag wuerde als 0 gelesen.)
  public func erc20TransferData(to : Text, amount : Nat) : Text {
    "0xa9059cbb" # pad64(Text.toLowercase(Text.trimStart(to, #text "0x"))) # pad64(natToHex(amount));
  };

  // ---- Self-Settlement (EIP-3009) ----
  // Calldata fuer transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32).
  // Damit fuehrt das Gate die signierte Zahlung selbst on-chain aus (kein Facilitator noetig).
  // sig ist die 65-Byte-EOA-Signatur (r|s|v) aus dem X-PAYMENT-Payload.
  /// EIP-3009 transferWithAuthorization calldata, so your canister can settle the payment itself.
  public func transferWithAuthData(from : Text, to : Text, value : Nat, validAfter : Nat, validBefore : Nat, nonce : Text, sig : Text) : Text {
    let sb = hexToBytes(Text.toLowercase(Text.trimStart(sig, #text "0x"))); // r(32) s(32) v(1)
    let r = hex(Array.subArray(sb, 0, 32));
    let s = hex(Array.subArray(sb, 32, 32));
    var v = Nat8.toNat(sb[64]);
    if (v < 27) v += 27; // EIP-3009 erwartet 27/28
    "0xe3ee160e"
    # pad64(Text.toLowercase(Text.trimStart(from, #text "0x")))
    # pad64(Text.toLowercase(Text.trimStart(to, #text "0x")))
    # pad64(natToHex(value))
    # pad64(natToHex(validAfter))
    # pad64(natToHex(validBefore))
    # pad64(Text.toLowercase(Text.trimStart(nonce, #text "0x")))
    # pad64(natToHex(v))
    # r
    # s;
  };

  // Extrahiert die Felder aus einem (bereits per verifyPayment geprueften) Payload und
  // baut die Settle-Calldata. Parsing identisch zu verifyPayment.
  /// Pulls the fields from a verified payload and returns transferWithAuthorization calldata, ready to sign.
  public func settleCalldata(payloadJson : Text) : Text {
    let p = Text.toLowercase(Text.replace(payloadJson, #text " ", ""));
    transferWithAuthData(
      jsonStr(p, "from"),
      jsonStr(p, "to"),
      decToNat(jsonStr(p, "value")),
      decToNat(jsonStr(p, "validafter")),
      decToNat(jsonStr(p, "validbefore")),
      jsonStr(p, "nonce"),
      jsonStr(p, "signature"),
    );
  };
};
