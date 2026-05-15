"""Tests for the attack-surface filter in absp.sinks.sweep.

The user's spec mandates that file/URI sink callsites are only catalog-worthy
when the enclosing class is exposed (Stub or ContentProvider). Plain utility
classes that happen to call `new File(...)` must be filtered out.
"""
from __future__ import annotations

import textwrap

from absp.sinks.java_scan import context_for_line
from absp.sinks.sweep import _is_exposed_context


def _ctx(src: str, line: int):
    return context_for_line(src, line)


def test_stub_class_is_exposed():
    src = textwrap.dedent("""\
        public class MyService extends IThing.Stub {
            public void doIt(String s) {
                File f = new File(s);
            }
        }
        """)
    assert _is_exposed_context(_ctx(src, 3))


def test_contentprovider_subclass_is_exposed():
    src = textwrap.dedent("""\
        public class MyProvider extends ContentProvider {
            public ParcelFileDescriptor openFile(Uri uri, String mode) {
                return null;
            }
        }
        """)
    assert _is_exposed_context(_ctx(src, 3))


def test_plain_helper_class_is_not_exposed():
    src = textwrap.dedent("""\
        public final class FileHelper {
            public static File child(File p, String name) {
                return new File(p, name);
            }
        }
        """)
    assert not _is_exposed_context(_ctx(src, 3))


def test_nested_anonymous_inside_stub_keeps_exposure():
    """A callsite inside an anonymous inner class that itself sits inside
    a Stub-extending outer should still count as exposed (the call runs
    under the Stub's caller identity)."""
    src = textwrap.dedent("""\
        public class Outer extends ISvc.Stub {
            public void m(String n) {
                Runnable r = new Runnable() {
                    public void run() {
                        File f = new File(n);
                    }
                };
            }
        }
        """)
    # line 5 is inside the anonymous Runnable; outer extends Stub.
    ctx = _ctx(src, 5)
    assert ctx is not None
    assert _is_exposed_context(ctx)
