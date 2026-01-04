"""
Taint Analyzer - Core analysis engine for detecting vulnerabilities.

This module contains the TaintAnalyzer class which performs static taint
analysis on Python AST to detect security vulnerabilities.
"""

import ast
from typing import List, Set, Optional

from taint_domain import (
    Pattern,
    TaintInfo,
    Vulnerability,
    VariableState,
    SourceInfo,
    SanitizerInfo,
)


class TaintAnalyzer:
    """Main taint analysis engine."""
    
    def __init__(self, patterns: List[Pattern], max_loop_iterations: int = 3):
        self.patterns = patterns
        self.max_loop_iterations = max_loop_iterations
        self.vulnerabilities: List[Vulnerability] = []
        self.var_state = VariableState()
        self.implicit_sources: Set[str] = set()  # Uninstantiated variables used as sources
        self.implicit_context: List[TaintInfo] = []  # Stack of implicit taint from enclosing conditions
    
    def analyze(self, tree: ast.Module) -> List[Vulnerability]:
        """Analyze an AST and return detected vulnerabilities."""
        self.vulnerabilities = []
        self.var_state = VariableState()
        self.implicit_sources = set()
        self.implicit_context = []
        
        # Analyze the code
        for stmt in tree.body:
            self._analyze_stmt(stmt)
        
        return self.vulnerabilities
    
    def _get_current_implicit_taint(self) -> TaintInfo:
        """Get the combined implicit taint from all enclosing conditions."""
        result = TaintInfo()
        for ctx in self.implicit_context:
            result = result.merge_with(ctx)
        return result
    
    def _analyze_stmt(self, stmt: ast.stmt):
        """Analyze a statement."""
        if isinstance(stmt, ast.Assign):
            self._analyze_assign(stmt)
        elif isinstance(stmt, ast.Expr):
            # Expression statement (e.g., function call)
            self._analyze_expr(stmt.value)
        elif isinstance(stmt, ast.If):
            self._analyze_if(stmt)
        elif isinstance(stmt, ast.While):
            self._analyze_while(stmt)
    
    def _analyze_assign(self, stmt: ast.Assign):
        """Analyze an assignment statement."""
        # Evaluate the RHS
        rhs_taint = self._analyze_expr(stmt.value)
        
        # Get implicit taint from enclosing conditions
        implicit_taint = self._get_current_implicit_taint()
        
        # Combine explicit (RHS) and implicit (condition) taints
        # The combined taint is used for sink checking
        combined_taint = rhs_taint.merge_with(implicit_taint)
        
        # Assign to each target
        for target in stmt.targets:
            if isinstance(target, ast.Name):
                target_name = target.id
                
                # Check if this variable is a sink in any pattern
                for pattern in self.patterns:
                    if target_name in pattern.sinks:
                        sink_info = (target_name, stmt.lineno)
                        self._record_sink(pattern, combined_taint, sink_info)
                
                # Store the combined taint (explicit + implicit from conditions)
                self.var_state.set(target_name, combined_taint.copy())
                
            elif isinstance(target, ast.Attribute):
                # Assigning to obj.attr - check if attr or base is a sink
                attr_name = target.attr
                base_name = self._get_base_name(target.value)
                
                # Check if attribute name is a sink
                for pattern in self.patterns:
                    if attr_name in pattern.sinks:
                        sink_info = (attr_name, stmt.lineno)
                        self._record_sink(pattern, combined_taint, sink_info)
                    # Also check if base object is a sink
                    if base_name and base_name in pattern.sinks:
                        sink_info = (base_name, stmt.lineno)
                        self._record_sink(pattern, combined_taint, sink_info)
                
                # Update the base object's taint (without marking as defined)
                if base_name:
                    current = self.var_state.get(base_name)
                    merged = current.merge_with(combined_taint)
                    self.var_state.update_taint(base_name, merged)
                    
            elif isinstance(target, ast.Subscript):
                # Assigning to arr[idx] - taint flows to arr
                base_name = self._get_base_name(target.value)
                if base_name:
                    # Analyze the index to get taint from it
                    idx_taint = self._analyze_expr(target.slice)
                    
                    # Get current taint of the container
                    current = self.var_state.get(base_name)
                    
                    # The taint that flows to the sink includes:
                    # 1. Current taint of the container
                    # 2. Taint from the index
                    # 3. Taint from the RHS
                    # 4. Implicit taint from conditions
                    all_taint = current.merge_with(idx_taint).merge_with(combined_taint)
                    
                    # Check if container is a sink
                    for pattern in self.patterns:
                        if base_name in pattern.sinks:
                            sink_info = (base_name, stmt.lineno)
                            # Record all taint flowing to this sink
                            self._record_sink(pattern, all_taint, sink_info)
                    
                    # Update the container's taint state (without marking as defined)
                    self.var_state.update_taint(base_name, all_taint)
    
    def _get_base_name(self, node: ast.expr) -> Optional[str]:
        """Get the base variable name from an expression."""
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            return self._get_base_name(node.value)
        elif isinstance(node, ast.Subscript):
            return self._get_base_name(node.value)
        return None
    
    def _analyze_expr(self, expr: ast.expr) -> TaintInfo:
        """Analyze an expression and return its taint info."""
        if isinstance(expr, ast.Constant):
            return TaintInfo()
        
        elif isinstance(expr, ast.Name):
            return self._analyze_name(expr)
        
        elif isinstance(expr, ast.BinOp):
            left_taint = self._analyze_expr(expr.left)
            right_taint = self._analyze_expr(expr.right)
            return left_taint.merge_with(right_taint)
        
        elif isinstance(expr, ast.UnaryOp):
            return self._analyze_expr(expr.operand)
        
        elif isinstance(expr, ast.BoolOp):
            result = TaintInfo()
            for value in expr.values:
                result = result.merge_with(self._analyze_expr(value))
            return result
        
        elif isinstance(expr, ast.Compare):
            result = self._analyze_expr(expr.left)
            for comp in expr.comparators:
                result = result.merge_with(self._analyze_expr(comp))
            return result
        
        elif isinstance(expr, ast.Call):
            return self._analyze_call(expr)
        
        elif isinstance(expr, ast.Attribute):
            return self._analyze_attribute(expr)
        
        elif isinstance(expr, ast.Subscript):
            return self._analyze_subscript(expr)
        
        return TaintInfo()
    
    def _analyze_name(self, node: ast.Name) -> TaintInfo:
        """Analyze a Name node."""
        var_name = node.id
        
        # Check if this variable is tainted
        taint = self.var_state.get(var_name).copy()
        
        # If variable is not definitely defined, it's an implicit source
        if not self.var_state.is_defined(var_name):
            source_info = (var_name, node.lineno)
            taint.add_source(source_info)
            self.implicit_sources.add(var_name)
        
        # Also check if the variable name is a source in any pattern
        for pattern in self.patterns:
            if var_name in pattern.sources:
                source_info = (var_name, node.lineno)
                taint.add_source(source_info)
        
        return taint
    
    def _analyze_call(self, call: ast.Call) -> TaintInfo:
        """Analyze a function call."""
        func_name = self._get_func_name(call.func)
        line = call.lineno
        
        # For method calls (obj.method()), also get taint from the object
        method_obj_taint = TaintInfo()
        if isinstance(call.func, ast.Attribute):
            method_obj_taint = self._analyze_expr(call.func.value)
        
        # First, analyze all arguments
        arg_taints: List[TaintInfo] = []
        for arg in call.args:
            arg_taints.append(self._analyze_expr(arg))
        for kw in call.keywords:
            arg_taints.append(self._analyze_expr(kw.value))
        
        # Combine all argument taints plus method object taint
        combined_taint = method_obj_taint.copy()
        for t in arg_taints:
            combined_taint = combined_taint.merge_with(t)
        
        # Get implicit taint from enclosing conditions
        implicit_taint = self._get_current_implicit_taint()
        
        result_taint = TaintInfo()
        
        # Check if this is a source for any pattern
        is_any_source = any(func_name in p.sources for p in self.patterns)
        if is_any_source:
            source_info = (func_name, line)
            result_taint.add_source(source_info)
        
        # Check if this is a sanitizer for any pattern
        # We apply all possible sanitizers and track them - filter by pattern later
        is_any_sanitizer = any(func_name in p.sanitizers for p in self.patterns)
        if is_any_sanitizer:
            sanitizer_info: SanitizerInfo = (func_name, line)
            # Apply sanitizer to both explicit and implicit taints
            sanitized_explicit = combined_taint.apply_sanitizer(sanitizer_info)
            sanitized_implicit = implicit_taint.apply_sanitizer(sanitizer_info)
            result_taint = result_taint.merge_with(sanitized_explicit).merge_with(sanitized_implicit)
        
        # Check each pattern for sinks
        for pattern in self.patterns:
            if func_name in pattern.sinks:
                sink_info: SourceInfo = (func_name, line)
                # Include both explicit taint from arguments and implicit taint from conditions
                all_taint = combined_taint.merge_with(implicit_taint)
                self._record_sink(pattern, all_taint, sink_info)
        
        # Propagate taint from arguments (except for sanitizers which transform it)
        if not is_any_sanitizer:
            result_taint = result_taint.merge_with(combined_taint)
        
        return result_taint
    
    def _get_func_name(self, func: ast.expr) -> str:
        """Get the function name from a call."""
        if isinstance(func, ast.Name):
            return func.id
        elif isinstance(func, ast.Attribute):
            return func.attr
        return ""
    
    def _analyze_attribute(self, attr: ast.Attribute) -> TaintInfo:
        """Analyze an attribute access."""
        # Get taint from the object
        obj_taint = self._analyze_expr(attr.value).copy()
        
        # Check if the base object is an uninstantiated variable (implicit source)
        base_name = self._get_base_name(attr.value)
        if base_name and not self.var_state.is_defined(base_name):
            source_info = (base_name, attr.lineno)
            obj_taint.add_source(source_info)
            self.implicit_sources.add(base_name)
        
        # Check if base object name is a source in any pattern
        if base_name:
            for pattern in self.patterns:
                if base_name in pattern.sources:
                    source_info = (base_name, attr.lineno)
                    obj_taint.add_source(source_info)
        
        return obj_taint
    
    def _analyze_subscript(self, sub: ast.Subscript) -> TaintInfo:
        """Analyze a subscript expression."""
        # Taint from both container and index
        container_taint = self._analyze_expr(sub.value)
        index_taint = self._analyze_expr(sub.slice)
        return container_taint.merge_with(index_taint)
    
    def _analyze_if(self, if_stmt: ast.If):
        """Analyze an if statement."""
        # Analyze condition to get its taint
        condition_taint = self._analyze_expr(if_stmt.test)
        
        # Push condition taint onto implicit context (marked as implicit)
        implicit_taint = condition_taint.make_implicit()
        self.implicit_context.append(implicit_taint)
        
        # Save current state
        state_before = self.var_state.copy()
        
        # Analyze 'then' branch
        for stmt in if_stmt.body:
            self._analyze_stmt(stmt)
        state_after_then = self.var_state.copy()
        
        # Restore and analyze 'else' branch
        self.var_state = state_before.copy()
        for stmt in if_stmt.orelse:
            self._analyze_stmt(stmt)
        state_after_else = self.var_state.copy()
        
        # Pop the implicit context
        self.implicit_context.pop()
        
        # Merge states from both branches
        self.var_state = state_after_then.merge_with(state_after_else)
    
    def _analyze_while(self, while_stmt: ast.While):
        """Analyze a while loop by unfolding."""
        # Analyze condition to get its taint
        condition_taint = self._analyze_expr(while_stmt.test)
        
        # Push condition taint onto implicit context (marked as implicit)
        implicit_taint = condition_taint.make_implicit()
        self.implicit_context.append(implicit_taint)
        
        # Unfold the loop multiple times until fixpoint
        for _ in range(self.max_loop_iterations):
            state_before = self.var_state.copy()
            
            # Analyze loop body
            for stmt in while_stmt.body:
                self._analyze_stmt(stmt)
            
            # Also analyze the condition again (for next iteration check)
            # Update implicit context with new condition taint
            new_condition_taint = self._analyze_expr(while_stmt.test)
            self.implicit_context[-1] = self.implicit_context[-1].merge_with(new_condition_taint.make_implicit())
            
            # Check for fixpoint
            # (simplified: just merge states)
            self.var_state = state_before.merge_with(self.var_state)
        
        # Pop the implicit context
        self.implicit_context.pop()
    
    def _record_sink(self, pattern: Pattern, taint: TaintInfo, sink: SourceInfo):
        """Record vulnerabilities for tainted data reaching a sink."""
        for source, entries in taint.flows.items():
            # Check if this source is relevant for this pattern
            source_name = source[0]
            if source_name not in pattern.sources and source_name not in self.implicit_sources:
                continue
            
            # Create flows list, filtering sanitizers to only those valid for this pattern
            flows = []
            for is_implicit, chain in entries:
                # Skip implicit flows if pattern doesn't track them
                if is_implicit and not pattern.implicit:
                    continue
                
                # Filter sanitizers to only those in this pattern's sanitizer set
                filtered_chain = [s for s in chain if s[0] in pattern.sanitizers]
                flow_type = "implicit" if is_implicit else "explicit"
                flows.append((flow_type, filtered_chain))
            
            if flows:
                vuln = Vulnerability(
                    pattern_name=pattern.name,
                    source=source,
                    sink=sink,
                    flows=flows
                )
                self.vulnerabilities.append(vuln)

