package routing

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"

	"github.com/wgtunnel/backend/geodata"
	"golang.org/x/net/idna"
)

const noRuleMatch = int(^uint(0) >> 1)

var errInvalidDomain = errors.New("invalid domain name")

type domainPattern struct {
	kind  geodata.DomainType
	value string
	regex *regexp.Regexp
}

type keywordPattern struct {
	value     string
	ruleIndex int
}

type regexPattern struct {
	regex     *regexp.Regexp
	ruleIndex int
}

type domainMatcher struct {
	full      map[string]int
	root      map[string]int
	keywords  []keywordPattern
	automaton *keywordAutomaton
	regex     []regexPattern
}

func newDomainMatcher() *domainMatcher {
	return &domainMatcher{
		full: make(map[string]int),
		root: make(map[string]int),
	}
}

func (m *domainMatcher) add(pattern domainPattern, ruleIndex int) {
	switch pattern.kind {
	case geodata.DomainFull:
		if previous, ok := m.full[pattern.value]; !ok || ruleIndex < previous {
			m.full[pattern.value] = ruleIndex
		}
	case geodata.DomainRootDomain:
		if previous, ok := m.root[pattern.value]; !ok || ruleIndex < previous {
			m.root[pattern.value] = ruleIndex
		}
	case geodata.DomainPlain:
		m.keywords = append(m.keywords, keywordPattern{value: pattern.value, ruleIndex: ruleIndex})
	case geodata.DomainRegex:
		m.regex = append(m.regex, regexPattern{regex: pattern.regex, ruleIndex: ruleIndex})
	}
}

func (m *domainMatcher) build(budget *compileBudget) (int, error) {
	if len(m.keywords) < 16 {
		return 0, nil
	}
	automaton, err := buildKeywordAutomaton(m.keywords, budget)
	if err != nil {
		return 0, err
	}
	m.automaton = automaton
	m.keywords = nil
	return len(automaton.nodes), nil
}

func (m *domainMatcher) match(domain string) int {
	best := noRuleMatch
	if index, ok := m.full[domain]; ok {
		best = index
	}
	for offset := 0; ; {
		if index, ok := m.root[domain[offset:]]; ok && index < best {
			best = index
		}
		next := strings.IndexByte(domain[offset:], '.')
		if next < 0 {
			break
		}
		offset += next + 1
	}
	if m.automaton != nil {
		if index := m.automaton.match(domain); index < best {
			best = index
		}
	} else {
		for _, pattern := range m.keywords {
			if pattern.ruleIndex < best && strings.Contains(domain, pattern.value) {
				best = pattern.ruleIndex
			}
		}
	}
	for _, pattern := range m.regex {
		if pattern.ruleIndex < best && pattern.regex.MatchString(domain) {
			best = pattern.ruleIndex
		}
	}
	return best
}

// NormalizeDomainName canonicalizes a DNS hostname to an IDNA A-label name.
func NormalizeDomainName(value string) (string, error) {
	return normalizeDomainName(value)
}

func normalizeDomainName(value string) (string, error) {
	// Bound work before IDNA mapping, including malformed input from a flow.
	if len(value) > 1024 {
		return "", errInvalidDomain
	}
	value = strings.ToLower(strings.TrimSpace(value))
	if strings.HasPrefix(value, "xn--") || strings.Contains(value, ".xn--") || strings.IndexFunc(value, func(r rune) bool { return r >= 128 }) >= 0 {
		var err error
		value, err = idna.Lookup.ToASCII(value)
		if err != nil {
			return "", fmt.Errorf("%w: %v", errInvalidDomain, err)
		}
	}
	value = strings.TrimSuffix(value, ".")
	if err := validateASCIIDomain(value); err != nil {
		return "", err
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return "", errInvalidDomain
	}
	return value, nil
}

func (c *profileCompiler) compileRegexp(value string) (*regexp.Regexp, error) {
	parsed, err := syntax.Parse(value, syntax.Perl)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", geodata.ErrInvalidRegex, err)
	}
	// Bound the expanded program before regexp.Compile expands counted
	// repetitions. Budget in conservative units, including rune tables.
	const maxProgramUnits = 65_536
	units := regexpProgramUnits(parsed, maxProgramUnits)
	if units > maxProgramUnits {
		return nil, &RoutingLimitError{Resource: "regular expression program units", Limit: maxProgramUnits}
	}
	if err := c.budget.addMatcherBytes(units * 64); err != nil {
		return nil, err
	}
	pattern, err := regexp.Compile(value)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", geodata.ErrInvalidRegex, err)
	}
	return pattern, nil
}

func regexpProgramUnits(re *syntax.Regexp, limit int64) int64 {
	units := int64(1 + len(re.Rune))
	if units > limit {
		return limit + 1
	}
	for _, sub := range re.Sub {
		units += regexpProgramUnits(sub, limit-units)
		if units > limit {
			return limit + 1
		}
	}
	if re.Op == syntax.OpRepeat {
		repetitions := int64(re.Max)
		if repetitions < 0 {
			repetitions = int64(re.Min) + 1
		}
		if repetitions > limit/units {
			return limit + 1
		}
		units *= repetitions
	}
	return units
}

func validateASCIIDomain(value string) error {
	if len(value) == 0 || len(value) > 253 {
		return errInvalidDomain
	}
	labelLength := 0
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '.' {
			if labelLength == 0 || value[i-1] == '-' {
				return errInvalidDomain
			}
			labelLength = 0
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return errInvalidDomain
		}
		if labelLength == 0 && c == '-' {
			return errInvalidDomain
		}
		labelLength++
		if labelLength > 63 {
			return errInvalidDomain
		}
	}
	if labelLength == 0 || value[len(value)-1] == '-' {
		return errInvalidDomain
	}
	return nil
}

type acBuildNode struct {
	next   map[byte]int
	fail   int
	output int
}

type acTransition struct {
	value byte
	next  int
}

type acNode struct {
	next   []acTransition
	fail   int
	output int
}

type keywordAutomaton struct {
	nodes []acNode
}

func buildKeywordAutomaton(patterns []keywordPattern, budget *compileBudget) (*keywordAutomaton, error) {
	const bytesPerState = 64
	if err := budget.addMatcherBytes(bytesPerState); err != nil {
		return nil, err
	}
	nodes := []acBuildNode{{output: noRuleMatch}}
	for _, pattern := range patterns {
		state := 0
		for i := 0; i < len(pattern.value); i++ {
			value := pattern.value[i]
			next, ok := nodes[state].next[value]
			if !ok {
				if err := budget.addMatcherBytes(bytesPerState); err != nil {
					return nil, err
				}
				if nodes[state].next == nil {
					nodes[state].next = make(map[byte]int)
				}
				next = len(nodes)
				nodes[state].next[value] = next
				nodes = append(nodes, acBuildNode{output: noRuleMatch})
			}
			state = next
		}
		if pattern.ruleIndex < nodes[state].output {
			nodes[state].output = pattern.ruleIndex
		}
	}
	queue := make([]int, 0, len(nodes))
	for _, child := range nodes[0].next {
		queue = append(queue, child)
	}
	for head := 0; head < len(queue); head++ {
		state := queue[head]
		for value, child := range nodes[state].next {
			failure := nodes[state].fail
			for failure != 0 {
				if _, ok := nodes[failure].next[value]; ok {
					break
				}
				failure = nodes[failure].fail
			}
			if next, ok := nodes[failure].next[value]; ok && next != child {
				nodes[child].fail = next
			}
			if nodes[nodes[child].fail].output < nodes[child].output {
				nodes[child].output = nodes[nodes[child].fail].output
			}
			queue = append(queue, child)
		}
	}
	result := &keywordAutomaton{nodes: make([]acNode, len(nodes))}
	for i, node := range nodes {
		result.nodes[i].fail = node.fail
		result.nodes[i].output = node.output
		result.nodes[i].next = make([]acTransition, 0, len(node.next))
		for value, next := range node.next {
			result.nodes[i].next = append(result.nodes[i].next, acTransition{value: value, next: next})
		}
		sort.Slice(result.nodes[i].next, func(a, b int) bool {
			return result.nodes[i].next[a].value < result.nodes[i].next[b].value
		})
	}
	return result, nil
}

func (n *acNode) transition(value byte) (int, bool) {
	i := sort.Search(len(n.next), func(i int) bool { return n.next[i].value >= value })
	if i == len(n.next) || n.next[i].value != value {
		return 0, false
	}
	return n.next[i].next, true
}

func (a *keywordAutomaton) match(value string) int {
	state := 0
	best := noRuleMatch
	for i := 0; i < len(value); i++ {
		for state != 0 {
			if _, ok := a.nodes[state].transition(value[i]); ok {
				break
			}
			state = a.nodes[state].fail
		}
		if next, ok := a.nodes[state].transition(value[i]); ok {
			state = next
		}
		if a.nodes[state].output < best {
			best = a.nodes[state].output
		}
	}
	return best
}
