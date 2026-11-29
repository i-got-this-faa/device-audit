package audit

import (
	"context"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
)

// EVMChain implements ReceiptSource over the same JSON-RPC node.
var _ ReceiptSource = (*EVMChain)(nil)

func optionalQuantity(value string) (*big.Int, error) {
	if value == "" {
		return nil, nil
	}
	return parseQuantity(value)
}

func (e *EVMChain) TransactionReceipt(ctx context.Context, hash string) (*ChainReceipt, error) {
	var raw *struct {
		TransactionHash   string `json:"transactionHash"`
		Status            string `json:"status"`
		BlockNumber       string `json:"blockNumber"`
		BlockHash         string `json:"blockHash"`
		From              string `json:"from"`
		To                string `json:"to"`
		GasUsed           string `json:"gasUsed"`
		EffectiveGasPrice string `json:"effectiveGasPrice"`
		L1Fee             string `json:"l1Fee"`
		Logs              []struct {
			Address string   `json:"address"`
			Topics  []string `json:"topics"`
			Data    string   `json:"data"`
		} `json:"logs"`
	}
	if err := e.rpc.Call(ctx, &raw, "eth_getTransactionReceipt", hash); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, nil
	}
	status, err1 := parseQuantity(raw.Status)
	number, err2 := parseQuantity(raw.BlockNumber)
	gasUsed, err3 := parseQuantity(raw.GasUsed)
	price, err4 := optionalQuantity(raw.EffectiveGasPrice)
	l1Fee, err5 := optionalQuantity(raw.L1Fee)
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil || !status.IsUint64() || !number.IsUint64() {
		return nil, errors.New("malformed transaction receipt")
	}
	out := &ChainReceipt{TransactionHash: strings.ToLower(raw.TransactionHash), Status: status.Uint64(), BlockNumber: number.Uint64(),
		BlockHash: strings.ToLower(raw.BlockHash), From: strings.ToLower(raw.From), To: strings.ToLower(raw.To),
		GasUsed: gasUsed, EffectiveGasPrice: price, L1Fee: l1Fee, Logs: []ChainLog{}}
	for _, l := range raw.Logs {
		topics := make([]string, len(l.Topics))
		for i, topic := range l.Topics {
			topics[i] = strings.ToLower(topic)
		}
		out.Logs = append(out.Logs, ChainLog{Address: strings.ToLower(l.Address), Topics: topics, Data: strings.ToLower(l.Data)})
	}
	return out, nil
}

func (e *EVMChain) TransactionInput(ctx context.Context, hash string) ([]byte, error) {
	var tx *struct {
		Input string `json:"input"`
	}
	if err := e.rpc.Call(ctx, &tx, "eth_getTransactionByHash", hash); err != nil {
		return nil, err
	}
	if tx == nil || !strings.HasPrefix(tx.Input, "0x") {
		return nil, errors.New("transaction unavailable")
	}
	return hex.DecodeString(tx.Input[2:])
}

func (e *EVMChain) block(ctx context.Context, tag string) (uint64, string, bool, error) {
	var block *struct {
		Number string `json:"number"`
		Hash   string `json:"hash"`
	}
	if err := e.rpc.Call(ctx, &block, "eth_getBlockByNumber", tag, false); err != nil {
		return 0, "", false, err
	}
	if block == nil {
		return 0, "", false, nil
	}
	number, err := parseQuantity(block.Number)
	if err != nil || !number.IsUint64() || !evmHash.MatchString(strings.ToLower(block.Hash)) {
		return 0, "", false, errors.New("malformed block")
	}
	return number.Uint64(), strings.ToLower(block.Hash), true, nil
}

func (e *EVMChain) CanonicalBlockHash(ctx context.Context, number uint64) (string, bool, error) {
	got, hash, found, err := e.block(ctx, quantity(new(big.Int).SetUint64(number)))
	if err != nil || !found {
		return "", false, err
	}
	if got != number {
		return "", false, errors.New("node returned another block")
	}
	return hash, true, nil
}

// FinalizedBlockNumber reads the "finalized" tag. A node without it cannot
// establish finality.
func (e *EVMChain) FinalizedBlockNumber(ctx context.Context) (uint64, error) {
	number, _, found, err := e.block(ctx, "finalized")
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, errors.New("no finalized block")
	}
	return number, nil
}

func (e *EVMChain) callAt(ctx context.Context, to string, data []byte, block *uint64) ([]byte, error) {
	tag := "latest"
	if block != nil {
		tag = quantity(new(big.Int).SetUint64(*block))
	}
	var out string
	if err := e.rpc.Call(ctx, &out, "eth_call", map[string]string{"to": to, "data": "0x" + hex.EncodeToString(data)}, tag); err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimPrefix(out, "0x"))
}

func (e *EVMChain) WriterAuthorizedAt(ctx context.Context, registry, writer string, block uint64) (bool, error) {
	word, err := addressWord(writer)
	if err != nil {
		return false, err
	}
	out, err := e.callAt(ctx, registry, append(append([]byte{}, selectorAuthorizedWriter...), word...), &block)
	if err != nil || len(out) != 32 {
		return false, errors.New("writer authorization unavailable")
	}
	value := new(big.Int).SetBytes(out)
	if value.Cmp(big.NewInt(1)) > 0 {
		return false, errors.New("malformed boolean")
	}
	return value.Sign() == 1, nil
}

func (e *EVMChain) StoredAnchorAt(ctx context.Context, registry, id string, block *uint64) (uint8, string, error) {
	idBytes, err := fixedHex(id, 32)
	if err != nil {
		return 0, "", err
	}
	out, err := e.callAt(ctx, registry, append(append([]byte{}, selectorAnchors...), idBytes...), block)
	if err != nil || len(out) != 64 {
		return 0, "", errors.New("anchor state unavailable")
	}
	version := new(big.Int).SetBytes(out[:32])
	if version.Cmp(big.NewInt(255)) > 0 {
		return 0, "", errors.New("malformed anchor version")
	}
	return uint8(version.Uint64()), hex.EncodeToString(out[32:]), nil
}

func (e *EVMChain) LatestNonce(ctx context.Context, writer string) (uint64, error) {
	n, err := e.quantityCall(ctx, "eth_getTransactionCount", writer, "latest")
	if err != nil || !n.IsUint64() {
		return 0, errors.New("nonce unavailable")
	}
	return n.Uint64(), nil
}
