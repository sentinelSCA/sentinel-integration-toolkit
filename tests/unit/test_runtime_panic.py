"""Regression tests for the observed PyO3 exception boundary.

The native exception class is simulated deliberately.
These tests do not induce a real Rust panic.
"""

import unittest

from unittest.mock import AsyncMock, patch

import test_boxlite_adapter as fixture

from sentinel_toolkit.errors import AuthorizationBlocked

from sentinel_toolkit.enforcement.guard import (
    DispatchUncertain,
)

from sentinel_toolkit.enforcement.sqlite_store import (
    SQLiteReplayStore,
)


SyntheticNativePanic = type(
    "PanicException",
    (BaseException,),
    {"__module__": "pyo3_runtime"},
)


class RuntimePanicTests(unittest.TestCase):

    def setUp(self):

        self.fx = fixture.BoxLiteAdapterTests(
            methodName="test_valid_allow"
        )

        self.addCleanup(self.fx.doCleanups)

        self.fx.setUp()

    def test_native_panic_during_initialization(self):

        self.fx.factory.side_effect = SyntheticNativePanic(
            "private runtime diagnostic"
        )

        with self.assertRaises(DispatchUncertain) as error:
            self.fx.execute()

        self.assertNotIn(
            "private runtime diagnostic",
            str(error.exception),
        )

        self.assertTrue(
            error.exception.__suppress_context__
        )

        self.fx.factory.assert_called_once()

        self.fx.box.exec.assert_not_awaited()

    def test_native_panic_during_guest_execution(self):

        self.fx.box.exec.side_effect = SyntheticNativePanic(
            "native execution panic"
        )

        raw = self.fx.signed()

        with self.assertRaises(DispatchUncertain):
            self.fx.execute(raw)

        with self.assertRaises(AuthorizationBlocked):
            self.fx.execute(raw)

        self.fx.factory.assert_called_once()

        self.fx.box.exec.assert_awaited_once()

    def test_native_panic_during_runtime_cleanup(self):

        raw = self.fx.signed()

        with patch.object(
            type(self.fx.box),
            "__aexit__",
            new=AsyncMock(
                side_effect=SyntheticNativePanic(
                    "native cleanup panic"
                )
            ),
        ):
            with self.assertRaises(DispatchUncertain):
                self.fx.execute(raw)

        with self.assertRaises(AuthorizationBlocked):
            self.fx.execute(raw)

        self.fx.box.exec.assert_awaited_once()

    def test_keyboard_interrupt_not_suppressed(self):

        self.fx.factory.side_effect = KeyboardInterrupt()

        raw = self.fx.signed()

        with self.assertRaises(KeyboardInterrupt):
            self.fx.execute(raw)

        with self.assertRaises(AuthorizationBlocked):
            self.fx.execute(raw)

        self.fx.factory.assert_called_once()

    def test_system_exit_not_suppressed(self):

        self.fx.factory.side_effect = SystemExit(17)

        raw = self.fx.signed()

        with self.assertRaises(SystemExit) as error:
            self.fx.execute(raw)

        self.assertEqual(error.exception.code, 17)

        with self.assertRaises(AuthorizationBlocked):
            self.fx.execute(raw)

        self.fx.factory.assert_called_once()

    def test_unknown_base_exception_not_suppressed(self):

        class UnknownRuntimeFailure(BaseException):
            pass

        self.fx.factory.side_effect = UnknownRuntimeFailure()

        with self.assertRaises(UnknownRuntimeFailure):
            self.fx.execute()

        self.fx.box.exec.assert_not_awaited()

    def test_same_name_wrong_module_not_suppressed(self):

        UnrelatedPanic = type(
            "PanicException",
            (BaseException,),
            {"__module__": "unrelated_runtime"},
        )

        self.fx.factory.side_effect = UnrelatedPanic()

        with self.assertRaises(UnrelatedPanic):
            self.fx.execute()

        self.fx.box.exec.assert_not_awaited()

    def test_native_panic_consumption_survives_reopen(self):

        raw = self.fx.signed()

        self.fx.factory.side_effect = SyntheticNativePanic(
            "initialization failure"
        )

        with self.assertRaises(DispatchUncertain):
            self.fx.execute(raw)

        self.fx.factory.side_effect = None

        reopened = SQLiteReplayStore(self.fx.path)

        self.fx.adapter = self.fx.new_adapter(reopened)

        with self.assertRaises(AuthorizationBlocked):
            self.fx.execute(raw)

        self.fx.factory.assert_called_once()

        self.fx.box.exec.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
