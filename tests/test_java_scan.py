"""Tests for absp.sinks.java_scan — the brace-counting Java structure scanner
that resolves (file, line) → (enclosing_class, enclosing_method)."""
from __future__ import annotations

import textwrap

from absp.sinks.java_scan import scan, context_for_line


def test_simple_method_lookup():
    src = textwrap.dedent("""\
        package x;
        public class Foo {
            public void bar(String name) {
                System.out.println(name);
                int q = 1;
            }
        }
        """)
    ctx = context_for_line(src, 4)
    assert ctx is not None
    assert ctx.enclosing_class_name() == "Foo"
    assert ctx.method is not None and ctx.method.name == "bar"


def test_nested_class_resolves_innermost():
    src = textwrap.dedent("""\
        public class Outer {
            static class Inner {
                public int do_thing(int x) {
                    return x + 1;
                }
            }
        }
        """)
    ctx = context_for_line(src, 4)
    assert ctx.enclosing_class_name() == "Inner"
    assert ctx.method.name == "do_thing"


def test_extends_stub_detected():
    src = textwrap.dedent("""\
        public class MyService extends IThing.Stub {
            @Override
            public void doIt(String s) {
                File f = new File(s);
            }
        }
        """)
    ctx = context_for_line(src, 4)
    assert ctx.is_in_binder_stub()
    assert "IThing.Stub" in ctx.extends_chain()[0]
    assert ctx.method.name == "doIt"


def test_control_flow_is_not_a_method():
    """if/for/while blocks must NOT push a method frame."""
    src = textwrap.dedent("""\
        public class C {
            public void m(int x) {
                if (x > 0) {
                    System.out.println("yes");
                }
            }
        }
        """)
    ctx = context_for_line(src, 4)
    assert ctx.method is not None and ctx.method.name == "m"


def test_multiline_method_header():
    """AOSP code commonly wraps long parameter lists across lines."""
    src = textwrap.dedent("""\
        public class C {
            public void requestChecksums(
                    String name,
                    int optional,
                    int required) {
                File f = new File(stageDir, name);
            }
        }
        """)
    ctx = context_for_line(src, 6)
    assert ctx.method.name == "requestChecksums"


def test_top_level_returns_none_method():
    src = textwrap.dedent("""\
        package x;
        public class C {
            int field = 1;
        }
        """)
    ctx = context_for_line(src, 3)
    assert ctx.enclosing_class_name() == "C"
    assert ctx.method is None
