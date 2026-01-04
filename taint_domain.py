"""
Taint Domain - Core data structures for taint analysis.

This module defines the abstract domain for tracking taint information,
including flow entries, taint propagation, and variable state management.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple


# Type aliases
SourceInfo = Tuple[str, int]  # (source_name, line_number)
SanitizerInfo = Tuple[str, int]  # (sanitizer_name, line_number)
FlowEntry = Tuple[bool, List[SanitizerInfo]]  # (is_implicit, sanitizers)


@dataclass
class Pattern:
    """Represents a vulnerability pattern."""
    name: str
    sources: Set[str]
    sanitizers: Set[str]
    sinks: Set[str]
    implicit: bool


@dataclass
class TaintInfo:
    """
    Tracks taint information for a value.
    
    Each flow is a tuple of (is_implicit, list_of_sanitizers_applied).
    We track multiple flows because the same value can be tainted by
    multiple sources through different paths.
    """
    # Maps source -> list of flow entries
    # Each entry is (is_implicit, sanitizer_chain)
    flows: Dict[SourceInfo, List[FlowEntry]] = field(default_factory=dict)
    
    def is_tainted(self) -> bool:
        return len(self.flows) > 0
    
    def copy(self) -> 'TaintInfo':
        """Create a deep copy of taint info."""
        new_flows = {}
        for source, entries in self.flows.items():
            new_flows[source] = [(is_imp, chain.copy()) for is_imp, chain in entries]
        return TaintInfo(flows=new_flows)
    
    def add_source(self, source: SourceInfo, is_implicit: bool = False):
        """Add a new source with no sanitizers."""
        new_entry = (is_implicit, [])
        if source not in self.flows:
            self.flows[source] = [new_entry]
        elif new_entry not in self.flows[source]:
            self.flows[source].append(new_entry)
    
    def merge_with(self, other: 'TaintInfo') -> 'TaintInfo':
        """Merge two taint infos (union of flows)."""
        result = self.copy()
        for source, entries in other.flows.items():
            if source not in result.flows:
                result.flows[source] = [(is_imp, chain.copy()) for is_imp, chain in entries]
            else:
                for is_imp, chain in entries:
                    entry = (is_imp, chain.copy())
                    # Avoid duplicate entries
                    if entry not in result.flows[source]:
                        result.flows[source].append(entry)
        return result
    
    def apply_sanitizer(self, sanitizer: SanitizerInfo) -> 'TaintInfo':
        """Apply a sanitizer to all flows, returning new TaintInfo.
        
        Note: If the sanitizer is already in the chain, we don't add it again.
        This prevents duplicate sanitizer entries from loop iterations.
        """
        result = TaintInfo()
        for source, entries in self.flows.items():
            result.flows[source] = []
            for is_implicit, chain in entries:
                # Only add sanitizer if it's not already in the chain
                if sanitizer not in chain:
                    new_chain = chain.copy()
                    new_chain.append(sanitizer)
                    result.flows[source].append((is_implicit, new_chain))
                else:
                    # Keep the chain as is
                    result.flows[source].append((is_implicit, chain.copy()))
        return result
    
    def make_implicit(self) -> 'TaintInfo':
        """Return a copy with all flows marked as implicit."""
        new_flows = {}
        for source, entries in self.flows.items():
            new_flows[source] = [(True, chain.copy()) for _, chain in entries]
        return TaintInfo(flows=new_flows)


@dataclass
class Vulnerability:
    """Represents a detected vulnerability."""
    pattern_name: str
    source: SourceInfo
    sink: SourceInfo
    flows: List[Tuple[str, List[SanitizerInfo]]]  # ("implicit"/"explicit", sanitizers)


class VariableState:
    """Tracks the taint state of all variables."""
    
    def __init__(self):
        self.state: Dict[str, TaintInfo] = {}
        self.defined: Set[str] = set()  # Variables that are definitely defined
    
    def get(self, var_name: str) -> TaintInfo:
        """Get taint info for a variable."""
        return self.state.get(var_name, TaintInfo())
    
    def set(self, var_name: str, taint: TaintInfo):
        """Set taint info for a variable and mark it as defined."""
        self.state[var_name] = taint
        self.defined.add(var_name)
    
    def update_taint(self, var_name: str, taint: TaintInfo):
        """Update taint info for a variable without marking it as defined.
        
        Used when assigning to obj.attr or arr[idx] where the base
        object's taint is updated but it's not considered "defined".
        """
        self.state[var_name] = taint
    
    def is_defined(self, var_name: str) -> bool:
        """Check if a variable is definitely defined."""
        return var_name in self.defined
    
    def copy(self) -> 'VariableState':
        """Create a deep copy of the state."""
        new_state = VariableState()
        for var, taint in self.state.items():
            new_state.state[var] = taint.copy()
        new_state.defined = self.defined.copy()
        return new_state
    
    def merge_with(self, other: 'VariableState') -> 'VariableState':
        """Merge two states (union of taints for each variable).
        
        A variable is only considered 'defined' if it's defined in BOTH states.
        """
        result = self.copy()
        
        # Merge taints
        for var, taint in other.state.items():
            if var in result.state:
                result.state[var] = result.state[var].merge_with(taint)
            else:
                result.state[var] = taint.copy()
        
        # A variable is only defined if defined in both branches
        result.defined = self.defined.intersection(other.defined)
        
        return result

