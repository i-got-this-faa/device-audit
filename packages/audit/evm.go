package audit

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/sha3"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
)

// Registry ABI selectors, the first four bytes of Keccak-256 of the signature.
var (
	selectorAnchor           = abiSelector("anchor(uint8,bytes32,bytes32)")
	selectorAnchors          = abiSelector("anchors(bytes32)")
	selectorAuthorizedWriter = abiSelector("authorizedWriters(address)")
	// OP Stack GasPriceOracle (Fjord and later) bounds the L1 data fee.
	selectorL1FeeUpperBound = abiSelector("getL1FeeUpperBound(uint256)")
)

// GasPriceOracleAddress is the OP Stack predeploy that Base uses.
const GasPriceOracleAddress = "0x420000000000000000000000000000000000000f"

func abiSelector(signature string) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(signature))
	return h.Sum(nil)[:4]
}

// Keccak256Hex returns 0x plus the lowercase Keccak-256 of data.
func Keccak256Hex(data []byte) string {
	h := sha3.NewLegacyKeccak256()
	h.Write(data)
	return "0x" + hex.EncodeToString(h.Sum(nil))
}

// TransactionHash is the EVM hash of a signed typed transaction envelope.
func TransactionHash(raw []byte) string { return Keccak256Hex(raw) }

// AnchorCalldata encodes anchor(1, id, C) from 64-character lowercase hex.
func AnchorCalldata(id, commitment string) ([]byte, error) {
	idBytes, err := fixedHex(id, 32)
	if err != nil {
		return nil, err
	}
	cBytes, err := fixedHex(commitment, 32)
	if err != nil {
		return nil, err
	}
	data := append([]byte{}, selectorAnchor...)
	version := make([]byte, 32)
	version[31] = 1
	data = append(data, version...)
	data = append(data, idBytes...)
	return append(data, cBytes...), nil
}

func fixedHex(value string, size int) ([]byte, error) {
	if len(value) != size*2 || value != strings.ToLower(value) {
		return nil, errors.New("invalid fixed-width hex")
	}
	return hex.DecodeString(value)
}

// CheckSignedAnchorCall decodes a signed EIP-1559 transaction and requires
// every signed field to equal the approved call, with zero value and no access
// list. The sender cannot be recovered without secp256k1; writer authorization
// at inclusion is checked by receipt reconciliation (#126).
func CheckSignedAnchorCall(raw []byte, call AnchorCall) error {
	if len(raw) < 2 || raw[0] != 0x02 {
		return errors.New("signed transaction is not EIP-1559")
	}
	fields, rest, err := rlpList(raw[1:])
	if err != nil || len(rest) != 0 || len(fields) != 12 {
		return errors.New("malformed signed transaction")
	}
	to, err := hex.DecodeString(strings.TrimPrefix(call.To, "0x"))
	if err != nil || len(to) != 20 {
		return errors.New("invalid recipient")
	}
	expect := [][]byte{
		new(big.Int).SetUint64(call.ChainID).Bytes(),
		new(big.Int).SetUint64(call.Nonce).Bytes(),
		call.MaxPriorityFeePerGas.Bytes(),
		call.MaxFeePerGas.Bytes(),
		new(big.Int).SetUint64(call.GasLimit).Bytes(),
		to,
		{},
		call.Data,
	}
	for i, want := range expect {
		if fields[i].list || !bytes.Equal(fields[i].payload, want) {
			return fmt.Errorf("signed field %d differs from the approved call", i)
		}
	}
	if !fields[8].list || len(fields[8].payload) != 0 {
		return errors.New("signed transaction carries an access list")
	}
	for i := 9; i < 12; i++ {
		if fields[i].list || len(fields[i].payload) > 32 || (len(fields[i].payload) > 0 && fields[i].payload[0] == 0) {
			return errors.New("malformed signature")
		}
	}
	if len(fields[9].payload) > 1 || (len(fields[9].payload) == 1 && fields[9].payload[0] != 1) || len(fields[10].payload) == 0 || len(fields[11].payload) == 0 {
		return errors.New("malformed signature")
	}
	return nil
}

type rlpItem struct {
	list    bool
	payload []byte
}

// rlpList decodes one canonical RLP list into its top-level items.
func rlpList(data []byte) ([]rlpItem, []byte, error) {
	item, rest, err := rlpNext(data)
	if err != nil || !item.list {
		return nil, nil, errors.New("expected RLP list")
	}
	var items []rlpItem
	body := item.payload
	for len(body) > 0 {
		next, remaining, err := rlpNext(body)
		if err != nil {
			return nil, nil, err
		}
		items = append(items, next)
		body = remaining
	}
	return items, rest, nil
}

func rlpNext(data []byte) (rlpItem, []byte, error) {
	if len(data) == 0 {
		return rlpItem{}, nil, errors.New("truncated RLP")
	}
	prefix := data[0]
	switch {
	case prefix < 0x80:
		return rlpItem{payload: data[:1]}, data[1:], nil
	case prefix <= 0xb7:
		n := int(prefix - 0x80)
		if len(data) < 1+n || (n == 1 && data[1] < 0x80) {
			return rlpItem{}, nil, errors.New("noncanonical RLP string")
		}
		return rlpItem{payload: data[1 : 1+n]}, data[1+n:], nil
	case prefix < 0xc0:
		return rlpLong(data, int(prefix-0xb7), false)
	case prefix <= 0xf7:
		n := int(prefix - 0xc0)
		if len(data) < 1+n {
			return rlpItem{}, nil, errors.New("truncated RLP list")
		}
		return rlpItem{list: true, payload: data[1 : 1+n]}, data[1+n:], nil
	default:
		return rlpLong(data, int(prefix-0xf7), true)
	}
}

func rlpLong(data []byte, lengthBytes int, list bool) (rlpItem, []byte, error) {
	if len(data) < 1+lengthBytes || lengthBytes > 4 || data[1] == 0 {
		return rlpItem{}, nil, errors.New("noncanonical RLP length")
	}
	n := 0
	for _, b := range data[1 : 1+lengthBytes] {
		n = n<<8 | int(b)
	}
	start := 1 + lengthBytes
	if n <= 55 || len(data) < start+n {
		return rlpItem{}, nil, errors.New("noncanonical RLP length")
	}
	return rlpItem{list: list, payload: data[start : start+n]}, data[start+n:], nil
}

// JSONRPC is a minimal JSON-RPC 2.0 client. Its errors never include the
// endpoint URL or response bodies, so credentials in a URL cannot leak.
type JSONRPC struct {
	endpoint string
	client   *http.Client
	id       atomic.Uint64
}

func NewJSONRPC(endpoint string, client *http.Client) (*JSONRPC, error) {
	if !strings.HasPrefix(endpoint, "https://") && !strings.HasPrefix(endpoint, "http://127.0.0.1") && !strings.HasPrefix(endpoint, "http://localhost") {
		return nil, errors.New("JSON-RPC endpoints must use HTTPS or loopback")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &JSONRPC{endpoint: endpoint, client: client}, nil
}

// RPCError is a JSON-RPC error object; only its code is exposed.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("json-rpc error %d", e.Code) }

func (c *JSONRPC) Call(ctx context.Context, result any, method string, params ...any) error {
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.id.Add(1), "method": method, "params": params})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid JSON-RPC request")
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		return fmt.Errorf("%s: transport unavailable", method)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", method, response.StatusCode)
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *RPCError       `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&envelope); err != nil {
		return fmt.Errorf("%s: malformed response", method)
	}
	if envelope.Error != nil {
		return fmt.Errorf("%s: %w", method, envelope.Error)
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(envelope.Result, result); err != nil {
		return fmt.Errorf("%s: malformed result", method)
	}
	return nil
}

// EVMChain implements AnchorChain over a JSON-RPC node.
type EVMChain struct {
	rpc *JSONRPC
	// RequireL1Fee makes a missing L1 fee oracle a quote failure. It is set
	// for Base Mainnet and Sepolia, whose writes always pay an L1 data fee.
	RequireL1Fee bool
}

func NewEVMChain(rpc *JSONRPC, chainID uint64) *EVMChain {
	return &EVMChain{rpc: rpc, RequireL1Fee: chainID == policy.MainnetChainID || chainID == policy.SepoliaChainID}
}

func parseQuantity(value string) (*big.Int, error) {
	if !strings.HasPrefix(value, "0x") || len(value) < 3 {
		return nil, errors.New("invalid quantity")
	}
	n, ok := new(big.Int).SetString(value[2:], 16)
	if !ok || n.Sign() < 0 {
		return nil, errors.New("invalid quantity")
	}
	return n, nil
}

func quantity(n *big.Int) string { return "0x" + n.Text(16) }

func (e *EVMChain) quantityCall(ctx context.Context, method string, params ...any) (*big.Int, error) {
	var value string
	if err := e.rpc.Call(ctx, &value, method, params...); err != nil {
		return nil, err
	}
	return parseQuantity(value)
}

func (e *EVMChain) ChainID(ctx context.Context) (uint64, error) {
	id, err := e.quantityCall(ctx, "eth_chainId")
	if err != nil || !id.IsUint64() {
		return 0, errors.New("chain id unavailable")
	}
	return id.Uint64(), nil
}

func (e *EVMChain) CodeKeccak256(ctx context.Context, address string) (string, error) {
	var code string
	if err := e.rpc.Call(ctx, &code, "eth_getCode", address, "latest"); err != nil {
		return "", err
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(code, "0x"))
	if err != nil || len(raw) == 0 {
		return "", errors.New("no runtime code")
	}
	return Keccak256Hex(raw), nil
}

func (e *EVMChain) call(ctx context.Context, to string, data []byte) ([]byte, error) {
	var out string
	if err := e.rpc.Call(ctx, &out, "eth_call", map[string]string{"to": to, "data": "0x" + hex.EncodeToString(data)}, "latest"); err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimPrefix(out, "0x"))
}

func (e *EVMChain) WriterAuthorized(ctx context.Context, registry, writer string) (bool, error) {
	word, err := addressWord(writer)
	if err != nil {
		return false, err
	}
	out, err := e.call(ctx, registry, append(append([]byte{}, selectorAuthorizedWriter...), word...))
	if err != nil || len(out) != 32 {
		return false, errors.New("writer authorization unavailable")
	}
	value := new(big.Int).SetBytes(out)
	if value.Cmp(big.NewInt(1)) > 0 {
		return false, errors.New("malformed boolean")
	}
	return value.Sign() == 1, nil
}

func (e *EVMChain) StoredAnchor(ctx context.Context, registry, id string) (uint8, string, error) {
	idBytes, err := fixedHex(id, 32)
	if err != nil {
		return 0, "", err
	}
	out, err := e.call(ctx, registry, append(append([]byte{}, selectorAnchors...), idBytes...))
	if err != nil || len(out) != 64 {
		return 0, "", errors.New("anchor state unavailable")
	}
	version := new(big.Int).SetBytes(out[:32])
	if version.Cmp(big.NewInt(255)) > 0 {
		return 0, "", errors.New("malformed anchor version")
	}
	return uint8(version.Uint64()), hex.EncodeToString(out[32:]), nil
}

func (e *EVMChain) PendingNonce(ctx context.Context, writer string) (uint64, error) {
	n, err := e.quantityCall(ctx, "eth_getTransactionCount", writer, "pending")
	if err != nil || !n.IsUint64() {
		return 0, errors.New("nonce unavailable")
	}
	return n.Uint64(), nil
}

// QuoteFee estimates gas with a 25% margin, caps the fee at twice the latest
// base fee plus the suggested tip, and adds the L1 data fee upper bound for a
// generously sized serialized transaction.
func (e *EVMChain) QuoteFee(ctx context.Context, from, to string, data []byte) (FeeQuote, error) {
	gas, err := e.quantityCall(ctx, "eth_estimateGas", map[string]string{"from": from, "to": to, "data": "0x" + hex.EncodeToString(data)})
	if err != nil || !gas.IsUint64() {
		return FeeQuote{}, errors.New("gas estimate unavailable")
	}
	var block struct {
		BaseFeePerGas string `json:"baseFeePerGas"`
	}
	if err := e.rpc.Call(ctx, &block, "eth_getBlockByNumber", "latest", false); err != nil {
		return FeeQuote{}, err
	}
	baseFee, err := parseQuantity(block.BaseFeePerGas)
	if err != nil {
		return FeeQuote{}, errors.New("base fee unavailable")
	}
	tip, err := e.quantityCall(ctx, "eth_maxPriorityFeePerGas")
	if err != nil {
		return FeeQuote{}, err
	}
	gasLimit := gas.Uint64() + gas.Uint64()/4
	maxFee := new(big.Int).Add(new(big.Int).Mul(baseFee, big.NewInt(2)), tip)
	quote := FeeQuote{GasLimit: gasLimit, MaxFeePerGas: maxFee, MaxPriorityFeePerGas: tip}
	// An unsigned EIP-1559 call is under 200 bytes plus calldata; bound it high.
	size := new(big.Int).SetInt64(int64(len(data) + 256))
	sizeWord := make([]byte, 32)
	size.FillBytes(sizeWord)
	out, err := e.call(ctx, GasPriceOracleAddress, append(append([]byte{}, selectorL1FeeUpperBound...), sizeWord...))
	switch {
	case err == nil && len(out) == 32:
		quote.L1FeeUpperBoundWei = new(big.Int).SetBytes(out)
	case e.RequireL1Fee:
		return FeeQuote{}, errors.New("L1 data fee bound unavailable")
	default:
		// A local chain without the OP Stack oracle pays no L1 data fee.
		quote.L1FeeUpperBoundWei = new(big.Int)
	}
	return quote, nil
}

func (e *EVMChain) SendRawTransaction(ctx context.Context, raw []byte) (string, error) {
	var hash string
	if err := e.rpc.Call(ctx, &hash, "eth_sendRawTransaction", "0x"+hex.EncodeToString(raw)); err != nil {
		return "", err
	}
	return strings.ToLower(hash), nil
}

func addressWord(address string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(address, "0x"))
	if err != nil || len(raw) != 20 || !strings.HasPrefix(address, "0x") {
		return nil, errors.New("invalid address")
	}
	return append(make([]byte, 12), raw...), nil
}

// RPCSigner asks a separate signing service for eth_signTransaction over the
// approved call. Clef, Web3Signer and Anvil expose this method; the key stays
// in that service. Its response must be the signed EIP-1559 envelope.
type RPCSigner struct{ rpc *JSONRPC }

func NewRPCSigner(rpc *JSONRPC) *RPCSigner { return &RPCSigner{rpc: rpc} }

func (s *RPCSigner) SignAnchorCall(ctx context.Context, call AnchorCall) ([]byte, error) {
	request := map[string]string{
		"type": "0x2", "from": call.From, "to": call.To, "value": "0x0",
		"chainId": quantity(new(big.Int).SetUint64(call.ChainID)), "nonce": quantity(new(big.Int).SetUint64(call.Nonce)),
		"gas": quantity(new(big.Int).SetUint64(call.GasLimit)), "maxFeePerGas": quantity(call.MaxFeePerGas),
		"maxPriorityFeePerGas": quantity(call.MaxPriorityFeePerGas), "data": "0x" + hex.EncodeToString(call.Data),
	}
	var result json.RawMessage
	if err := s.rpc.Call(ctx, &result, "eth_signTransaction", request); err != nil {
		return nil, err
	}
	var encoded string
	if json.Unmarshal(result, &encoded) != nil {
		var object struct {
			Raw string `json:"raw"`
		}
		if json.Unmarshal(result, &object) != nil || object.Raw == "" {
			return nil, errors.New("signer returned no signed transaction")
		}
		encoded = object.Raw
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(encoded, "0x"))
	if err != nil || !strings.HasPrefix(encoded, "0x") {
		return nil, errors.New("signer returned malformed bytes")
	}
	return raw, nil
}
