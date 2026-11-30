package crypto

import (
	"encoding/base64"
	"encoding/json"
)

var xorKey = []byte{0x4a, 0x7b, 0x2c, 0x9d}

func XorData(data []byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ xorKey[i%len(xorKey)]
	}
	return out
}

func DecodePayload(b64 string) (map[string]interface{}, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	plain := XorData(raw)
	var data map[string]interface{}
	if err := json.Unmarshal(plain, &data); err != nil {
		return nil, err
	}
	return data, nil
}

func EncodePayload(data map[string]interface{}) (string, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	xored := XorData(raw)
	return base64.StdEncoding.EncodeToString(xored), nil
}
