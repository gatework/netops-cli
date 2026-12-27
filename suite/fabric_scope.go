package suite

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric"
	ncli "github.com/gatework/netops/v2/cli"
)

// FabricScope selects the forwarding domain at either end of a pinned path.
type FabricScope struct {
	Region string
	VLAN   int
	VNI    int
}

func (s *FabricScope) bind(cmd *cobra.Command, prefix string) {
	f := cmd.Flags()
	f.StringVar(&s.Region, prefix+"-region", "", "Fabric 区域")
	f.IntVar(&s.VLAN, prefix+"-vlan", 0, "Fabric VLAN")
	f.IntVar(&s.VNI, prefix+"-vni", 0, "Fabric VNI")
}

func (s *FabricScope) add(in input, prefix string) {
	if s.Region != "" {
		in[prefix+"-region"] = s.Region
	}
	if s.VLAN != 0 {
		in[prefix+"-vlan"] = s.VLAN
	}
	if s.VNI != 0 {
		in[prefix+"-vni"] = s.VNI
	}
}

func scopeSchema(in input) {
	for _, p := range []string{"src-", "dst-"} {
		in[p+"region"] = input{"type": "string", "minLength": 1, "maxLength": 128}
		in[p+"vlan"] = input{"type": "integer", "minimum": 1, "maximum": int(fabric.MaxVLAN)}
		in[p+"vni"] = input{"type": "integer", "minimum": 1, "maximum": int(fabric.MaxVNI)}
	}
}

func (s *FabricScope) decode(in input, prefix string) error {
	s.Region = property(in, prefix+"-region")
	var err error
	s.VLAN, err = pageNumber(in, prefix+"-vlan", 0, 1, int(fabric.MaxVLAN))
	if err != nil {
		return err
	}
	s.VNI, err = pageNumber(in, prefix+"-vni", 0, 1, int(fabric.MaxVNI))
	return err
}

func (s *FabricScope) validate() error {
	if s.VLAN < 0 || s.VLAN > int(fabric.MaxVLAN) || s.VNI < 0 || s.VNI > int(fabric.MaxVNI) || len(s.Region) > 128 {
		return fmt.Errorf("%w: Fabric 作用域超出范围", ncli.ErrUsage)
	}
	return nil
}
