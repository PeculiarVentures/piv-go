package qualification

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ObjectRecord uses the same public JSON fields as piv diag object list.
type ObjectRecord struct {
	Name    string `json:"name"`
	Tag     string `json:"tag"`
	Present bool   `json:"present"`
	Size    int    `json:"size,omitempty"`
}

// ObjectListResult contains the standard object inventory used by the CLI.
type ObjectListResult struct {
	Objects []ObjectRecord `json:"objects"`
}

// ListObjects reproduces the CLI's object result while preserving transport failures.
func ListObjects(client *piv.Client) (ObjectListResult, error) {
	result := ObjectListResult{Objects: make([]ObjectRecord, 0, len(piv.KnownObjects()))}
	for _, object := range piv.KnownObjects() {
		data, err := client.GetData(object.Tag)
		if err != nil {
			if _, ok := piv.CommandResponseStatus(err); !ok {
				return result, fmt.Errorf("object inventory transport: %w", err)
			}
		}
		result.Objects = append(result.Objects, ObjectRecord{Name: object.Name, Tag: strings.ToUpper(hex.EncodeToString(iso7816.EncodeTag(object.Tag))), Present: err == nil, Size: len(data)})
	}
	return result, nil
}
