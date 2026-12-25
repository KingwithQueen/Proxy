package router

import (
	"context"
	"fmt"
	stdnet "net"
	"regexp"
	"strings"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
)

type Rule struct {
	Tag         string
	RuleTag     string
	RuleSummary string
	Balancer    *Balancer
	Condition   Condition
	Webhook     *WebhookNotifier
}

func (r *Rule) GetTag() (string, error) {
	if r.Balancer != nil {
		return r.Balancer.PickOutbound()
	}
	return r.Tag, nil
}

// Apply checks rule matching of current routing context.
func (r *Rule) Apply(ctx routing.Context) bool {
	return r.Condition.Apply(ctx)
}

func (rr *RoutingRule) BuildCondition() (Condition, error) {
	conds := NewConditionChan()

	if len(rr.LocalOs) > 0 {
		conds.Add(NewLocalOSMatcher(rr.LocalOs))
	}

	if len(rr.InboundTag) > 0 {
		conds.Add(NewInboundTagMatcher(rr.InboundTag))
	}

	if len(rr.Networks) > 0 {
		conds.Add(NewNetworkMatcher(rr.Networks))
	}

	if len(rr.Protocol) > 0 {
		conds.Add(NewProtocolMatcher(rr.Protocol))
	}

	if rr.PortList != nil {
		conds.Add(NewPortMatcher(rr.PortList, MatcherAsType_Target))
	}

	if rr.SourcePortList != nil {
		conds.Add(NewPortMatcher(rr.SourcePortList, MatcherAsType_Source))
	}

	if rr.LocalPortList != nil {
		conds.Add(NewPortMatcher(rr.LocalPortList, MatcherAsType_Local))
	}

	if rr.VlessRouteList != nil {
		conds.Add(NewPortMatcher(rr.VlessRouteList, MatcherAsType_VlessRoute))
	}

	if len(rr.UserEmail) > 0 {
		conds.Add(NewUserMatcher(rr.UserEmail))
	}

	if len(rr.Attributes) > 0 {
		configuredKeys := make(map[string]*regexp.Regexp)
		for key, value := range rr.Attributes {
			configuredKeys[strings.ToLower(key)] = regexp.MustCompile(value)
		}
		conds.Add(&AttributeMatcher{configuredKeys})
	}

	if len(rr.Ip) > 0 {
		cond, err := NewIPMatcher(rr.Ip, MatcherAsType_Target)
		if err != nil {
			return nil, err
		}
		conds.Add(cond)
	}

	if len(rr.SourceIp) > 0 {
		cond, err := NewIPMatcher(rr.SourceIp, MatcherAsType_Source)
		if err != nil {
			return nil, err
		}
		conds.Add(cond)
	}

	if len(rr.LocalIp) > 0 {
		cond, err := NewIPMatcher(rr.LocalIp, MatcherAsType_Local)
		if err != nil {
			return nil, err
		}
		conds.Add(cond)
		errors.LogWarning(context.Background(), "Due to some limitations, in UDP connections, localIP is always equal to listen interface IP, so \"localIP\" rule condition does not work properly on UDP inbound connections that listen on all interfaces")
	}

	if len(rr.Domain) > 0 {
		cond, err := NewDomainMatcher(rr.Domain)
		if err != nil {
			return nil, err
		}
		conds.Add(cond)
	}

	if len(rr.Process) > 0 {
		conds.Add(NewProcessNameMatcher(rr.Process))
	}

	if conds.Len() == 0 {
		return nil, errors.New("this rule has no effective fields")
	}

	return conds, nil
}

// SummarizeRule builds a concise human-readable label for a routing rule.
func (rr *RoutingRule) SummarizeRule() string {
	if rr == nil {
		return ""
	}
	if rr.RuleTag != "" {
		return rr.RuleTag
	}

	var parts []string
	if len(rr.Domain) > 0 {
		parts = append(parts, summarizeDomainRules(rr.Domain))
	}
	if len(rr.Ip) > 0 {
		parts = append(parts, summarizeIPRules(rr.Ip))
	}
	if len(rr.Process) > 0 {
		parts = append(parts, summarizeStrings("process", rr.Process))
	}
	if len(rr.Protocol) > 0 {
		parts = append(parts, summarizeStrings("protocol", rr.Protocol))
	}
	if rr.PortList != nil && len(rr.PortList.Range) > 0 {
		parts = append(parts, summarizePortList(rr.PortList))
	}
	if len(rr.InboundTag) > 0 {
		parts = append(parts, summarizeStrings("inbound", rr.InboundTag))
	}
	if len(rr.Networks) > 0 && len(parts) == 0 {
		var nets []string
		for _, n := range rr.Networks {
			nets = append(nets, strings.ToLower(n.String()))
		}
		if len(nets) == 2 && ((nets[0] == "tcp" && nets[1] == "udp") || (nets[0] == "udp" && nets[1] == "tcp")) {
			parts = append(parts, "final")
		} else {
			parts = append(parts, "network:"+strings.Join(nets, ","))
		}
	}
	if len(parts) == 0 {
		return "rule"
	}
	return strings.Join(parts, " & ")
}

func summarizeDomainRules(rules []*geodata.DomainRule) string {
	var labels []string
	for _, r := range rules {
		switch v := r.GetValue().(type) {
		case *geodata.DomainRule_Geosite:
			if v.Geosite != nil && v.Geosite.Code != "" {
				label := "geosite:" + v.Geosite.Code
				if v.Geosite.Attrs != "" {
					label += "@" + v.Geosite.Attrs
				}
				labels = append(labels, label)
			}
		case *geodata.DomainRule_Custom:
			if v.Custom != nil && v.Custom.Value != "" {
				labels = append(labels, v.Custom.Value)
			}
		}
		if len(labels) >= 2 {
			break
		}
	}
	if len(labels) == 0 {
		return fmt.Sprintf("domain(%d)", len(rules))
	}
	if len(rules) > len(labels) {
		return fmt.Sprintf("domain:%s(+%d)", labels[0], len(rules)-1)
	}
	return "domain:" + strings.Join(labels, ",")
}

func summarizeIPRules(rules []*geodata.IPRule) string {
	if len(rules) == 2 {
		c0 := rules[0].GetCustom().GetCidr()
		c1 := rules[1].GetCustom().GetCidr()
		if c0 != nil && c1 != nil && c0.Prefix == 0 && c1.Prefix == 0 {
			return "final"
		}
	}
	var labels []string
	for _, r := range rules {
		switch v := r.GetValue().(type) {
		case *geodata.IPRule_Geoip:
			if v.Geoip != nil && v.Geoip.Code != "" {
				labels = append(labels, "geoip:"+v.Geoip.Code)
			}
		case *geodata.IPRule_Custom:
			if v.Custom != nil && v.Custom.Cidr != nil {
				ip := stdnet.IP(v.Custom.Cidr.Ip)
				labels = append(labels, fmt.Sprintf("%s/%d", ip.String(), v.Custom.Cidr.Prefix))
			}
		}
		if len(labels) >= 2 {
			break
		}
	}
	if len(labels) == 0 {
		return fmt.Sprintf("ip(%d)", len(rules))
	}
	if len(rules) > len(labels) {
		return fmt.Sprintf("ip:%s(+%d)", labels[0], len(rules)-1)
	}
	return "ip:" + strings.Join(labels, ",")
}

func summarizePortList(pl *net.PortList) string {
	r := pl.Range[0]
	var first string
	if r.From == r.To {
		first = fmt.Sprintf("%d", r.From)
	} else {
		first = fmt.Sprintf("%d-%d", r.From, r.To)
	}
	if len(pl.Range) > 1 {
		return fmt.Sprintf("port:%s(+%d)", first, len(pl.Range)-1)
	}
	return "port:" + first
}

func summarizeStrings(prefix string, items []string) string {
	if len(items) == 1 {
		return prefix + ":" + items[0]
	}
	if len(items) == 2 && len(items[0])+len(items[1]) <= 24 {
		return prefix + ":" + items[0] + "," + items[1]
	}
	return fmt.Sprintf("%s:%s(+%d)", prefix, items[0], len(items)-1)
}

// Build builds the balancing rule
func (br *BalancingRule) Build(ctx context.Context, ohm outbound.Manager, observer observatory.Observatory) (*Balancer, error) {
	strategy := strings.ToLower(br.Strategy)
	needsObserver := strategy == "leastping" || strategy == "leastload" ||
		(br.FallbackTag != "" && (strategy == "" || strategy == "random" || strategy == "roundrobin"))
	if needsObserver && observer == nil {
		return nil, errors.New("balancing strategy ", br.Strategy, " requires an observatory")
	}
	var fallbackObserver observatory.Observatory
	if br.FallbackTag != "" {
		fallbackObserver = observer
	}
	switch strategy {
	case "leastping":
		return &Balancer{
			selectors:   br.OutboundSelector,
			strategy:    &LeastPingStrategy{ctx: ctx, observatory: observer},
			fallbackTag: br.FallbackTag,
			ohm:         ohm,
		}, nil
	case "roundrobin":
		return &Balancer{
			selectors:   br.OutboundSelector,
			strategy:    &RoundRobinStrategy{ctx: ctx, observatory: fallbackObserver},
			fallbackTag: br.FallbackTag,
			ohm:         ohm,
		}, nil
	case "leastload":
		i, err := br.StrategySettings.GetInstance()
		if err != nil {
			return nil, err
		}
		s, ok := i.(*StrategyLeastLoadConfig)
		if !ok {
			return nil, errors.New("not a StrategyLeastLoadConfig")
		}
		leastLoadStrategy := NewLeastLoadStrategy(s)
		leastLoadStrategy.ctx = ctx
		leastLoadStrategy.observer = observer
		return &Balancer{
			selectors:   br.OutboundSelector,
			ohm:         ohm,
			fallbackTag: br.FallbackTag,
			strategy:    leastLoadStrategy,
		}, nil
	case "random":
		fallthrough
	case "":
		return &Balancer{
			selectors:   br.OutboundSelector,
			ohm:         ohm,
			fallbackTag: br.FallbackTag,
			strategy:    &RandomStrategy{ctx: ctx, observatory: fallbackObserver},
		}, nil
	default:
		return nil, errors.New("unrecognized balancer type")
	}
}
