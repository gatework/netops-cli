package suite

import (
	"context"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/swtele"
)

func (s runtimeSample) active() bool {
	return s.port.Up() && s.port.Admin == swtele.StateUp && (s.port.Protocol == swtele.StateUnknown || s.port.Protocol == swtele.StateUp)
}

func readUplink(ctx context.Context, scope inspectionScope, pin *portPin, port string, t *taskResult) (runtimeSample, error) {
	req, gap, err := scope.member(ctx, pin.module, pin.id)
	if err != nil {
		return runtimeSample{}, err
	}
	var sample runtimeSample
	if gap == "" {
		sample, gap, err = decodeUplink(ctx, req, port, scope.timing)
		if err != nil {
			return runtimeSample{}, err
		}
	}
	if gap != "" {
		t.gapAt(pin.module+"."+gap, pin.id, scope.deviceKey)
		return runtimeSample{}, nil
	}
	pin.at = sample.runtime.FirstObservedAt
	for _, id := range sample.runtime.ObservationIDs {
		t.addEvidence(id)
	}
	return sample, nil
}

func uplinkDimensions() []evidence.Dimension {
	return []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters, swtele.DimSystem, swtele.DimNeighbors, swtele.DimAggregates}
}

func decodeUplink(ctx context.Context, req replay.Request, port string, timing diagnosisTiming) (runtimeSample, string, error) {
	var empty runtimeSample
	sample, gap, err := decodeRuntime(ctx, req, port, uplinkDimensions()...)
	if err != nil || gap != "" {
		return empty, gap, err
	}
	s := sample.runtime
	switch {
	case s.FirstObservedAt.IsZero() || s.LastObservedAt.After(timing.asOf):
		return empty, "time_unverified", nil
	case timing.stale("swtele", s.FirstObservedAt):
		return empty, "stale_evidence", nil
	case !contemporaneous(s.FirstObservedAt, s.LastObservedAt):
		return empty, "observation_time_skew", nil
	}
	return sample, "", nil
}
