package suite

import (
	"fmt"
	"math"

	ncli "github.com/gatework/netops/v2/cli"
)

const (
	defaultQueryRows = 100
	maxQueryRows     = 1000
	maxQueryOffset   = math.MaxInt32
)

func pagedOutcome(action string, in input) (*taskResult, error) {
	d := newOutcome(action)
	var err error
	d.limit, err = pageNumber(in, "limit", defaultQueryRows, 1, maxQueryRows)
	if err != nil {
		return nil, err
	}
	d.offset, err = pageNumber(in, "offset", 0, 0, maxQueryOffset)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func pageNumber(in input, field string, fallback, first, last int) (int, error) {
	value, present := in[field]
	if !present {
		return fallback, nil
	}
	switch v := value.(type) {
	case int:
		if v >= first && v <= last {
			return v, nil
		}
	case float64:
		if v >= float64(first) && v <= float64(last) && math.Trunc(v) == v {
			return int(v), nil
		}
	}
	return 0, ncli.WithIssue(fmt.Errorf("%w: %s 须为 %d 至 %d 的整数", ncli.ErrUsage, field, first, last), field, "invalid_value")
}

func (d *taskResult) addRow(row input, refs ...string) {
	d.total++
	if d.total <= d.offset || len(d.rows) >= d.limit {
		return
	}
	d.rows = append(d.rows, row)
	for _, ref := range refs {
		d.addEvidence(ref)
	}
}
