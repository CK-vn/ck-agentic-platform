"""Device credential storage in the macOS login Keychain.

Calls Security.framework directly. The `security` command-line tool takes the
secret as an argument, which other local processes can read from the process list.
"""
from __future__ import annotations

import ctypes
import sys
from ctypes import POINTER, byref, c_char_p, c_int32, c_uint32, c_void_p

from .errors import ConnectorError

SERVICE = "com.ck.coding-connector"
_NOT_FOUND = -25300


class Keychain:
    def __init__(self, service: str = SERVICE):
        if sys.platform != "darwin":
            raise ConnectorError("The connector stores credentials in the macOS Keychain and only runs on macOS.")
        self._service = service.encode()
        sec = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
        cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        signatures = {
            "SecKeychainFindGenericPassword": [c_void_p, c_uint32, c_char_p, c_uint32, c_char_p,
                                               POINTER(c_uint32), POINTER(c_void_p), POINTER(c_void_p)],
            "SecKeychainAddGenericPassword": [c_void_p, c_uint32, c_char_p, c_uint32, c_char_p,
                                              c_uint32, c_char_p, POINTER(c_void_p)],
            "SecKeychainItemModifyAttributesAndData": [c_void_p, c_void_p, c_uint32, c_char_p],
            "SecKeychainItemDelete": [c_void_p],
            "SecKeychainItemFreeContent": [c_void_p, c_void_p],
        }
        for name, argtypes in signatures.items():
            function = getattr(sec, name)
            function.argtypes, function.restype = argtypes, c_int32
        cf.CFRelease.argtypes, cf.CFRelease.restype = [c_void_p], None
        self._sec, self._cf = sec, cf

    def _find(self, account: str):
        """Return (secret, item_ref); (None, None) when there is no item."""
        acct = account.encode()
        length, data, item = c_uint32(), c_void_p(), c_void_p()
        status = self._sec.SecKeychainFindGenericPassword(
            None, len(self._service), self._service, len(acct), acct, byref(length), byref(data), byref(item))
        if status == _NOT_FOUND:
            return None, None
        self._check(status, "read")
        try:
            return ctypes.string_at(data, length.value).decode(), item
        finally:
            self._sec.SecKeychainItemFreeContent(None, data)

    def get(self, account: str):
        secret, item = self._find(account)
        if item:
            self._cf.CFRelease(item)
        return secret

    def set(self, account: str, secret: str) -> None:
        acct, value = account.encode(), secret.encode()
        _, item = self._find(account)
        if item:
            try:
                self._check(self._sec.SecKeychainItemModifyAttributesAndData(item, None, len(value), value), "update")
            finally:
                self._cf.CFRelease(item)
            return
        self._check(self._sec.SecKeychainAddGenericPassword(
            None, len(self._service), self._service, len(acct), acct, len(value), value, None), "write")

    def delete(self, account: str) -> None:
        _, item = self._find(account)
        if item:
            try:
                self._check(self._sec.SecKeychainItemDelete(item), "delete")
            finally:
                self._cf.CFRelease(item)

    @staticmethod
    def _check(status: int, action: str) -> None:
        if status != 0:
            raise ConnectorError(
                f"Keychain {action} failed (OSStatus {status}). Unlock the login keychain and try again.")
