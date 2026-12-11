"""X-Plane SDK knowledge: entry points, function signatures and type names.

The table below mirrors the public XPLM headers shipped in the X-Plane SDK
(``SDK/CHeaders/XPLM`` and ``SDK/CHeaders/Widgets``). It gives the rewriter a
stable source of truth for return types, even when the SDK is not installed.
When an SDK is available, :func:`load_header_signatures` reads the real headers
and those prototypes take priority.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator

from .config import config_path, read_config
from .util import read_text

# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EntryPoint:
    """An exported plugin callback required by X-Plane."""

    name: str
    returns: str
    params: str
    description: str

    @property
    def prototype(self) -> str:
        return f"{self.returns} {self.name}({self.params})"


ENTRY_POINTS: dict[str, EntryPoint] = {
    "XPluginStart": EntryPoint(
        "XPluginStart",
        "int",
        "char * outName, char * outSig, char * outDesc",
        "Called once at load. Return 1 when the plugin started, 0 to reject the load.",
    ),
    "XPluginStop": EntryPoint(
        "XPluginStop",
        "void",
        "void",
        "Called once at unload. Free resources here.",
    ),
    "XPluginEnable": EntryPoint(
        "XPluginEnable",
        "int",
        "void",
        "Called when the plugin is enabled. Return 1 on success.",
    ),
    "XPluginDisable": EntryPoint(
        "XPluginDisable",
        "void",
        "void",
        "Called when the plugin is disabled. Stop callbacks here.",
    ),
    "XPluginReceiveMessage": EntryPoint(
        "XPluginReceiveMessage",
        "void",
        "XPLMPluginID inFromWho, intptr_t inMessage, void * inParam",
        "Called for inter-plugin messages (XPLM_MSG_*).",
    ),
}

REQUIRED_ENTRY_POINTS: tuple[str, ...] = tuple(ENTRY_POINTS)

# ---------------------------------------------------------------------------
# XPLM / XPWidgets functions
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Signature:
    """A single SDK function prototype."""

    returns: str
    params: str
    header: str
    category: str = ""


def _sig(returns: str, params: str, header: str, category: str = "") -> Signature:
    return Signature(returns=returns, params=params, header=header, category=category)


XPLM_FUNCTIONS: dict[str, Signature] = {
    # XPLMPlugin.h
    "XPLMGetMyID": _sig("XPLMPluginID", "void", "XPLMPlugin.h", "plugin"),
    "XPLMGetPluginInfo": _sig(
        "void",
        "XPLMPluginID inPlugin, char * outName, char * outFilePath, char * outSignature, char * outDescription",
        "XPLMPlugin.h",
        "plugin",
    ),
    "XPLMFindPluginBySignature": _sig("XPLMPluginID", "const char * inSignature", "XPLMPlugin.h", "plugin"),
    "XPLMGetPluginInfoInMemory": _sig(
        "void",
        "XPLMPluginID inPlugin, char * outName, char * outFilePath, char * outSignature, char * outDescription",
        "XPLMPlugin.h",
        "plugin",
    ),
    "XPLMSendMessageToPlugin": _sig(
        "void", "XPLMPluginID inPlugin, int inMessage, void * inParam", "XPLMPlugin.h", "plugin"
    ),
    "XPLMReloadPlugins": _sig("void", "void", "XPLMPlugin.h", "plugin"),
    "XPLMGetAllPluginInfo": _sig("void", "int inIndex, XPLMPluginID * outID", "XPLMPlugin.h", "plugin"),

    # XPLMDataAccess.h
    "XPLMFindDataRef": _sig("XPLMDataRef", "const char * inDataRefName", "XPLMDataAccess.h", "data"),
    "XPLMGetDataRefTypes": _sig("XPLMDataTypeID", "XPLMDataRef inDataRef", "XPLMDataAccess.h", "data"),
    "XPLMGetDatai": _sig("int", "XPLMDataRef inDataRef", "XPLMDataAccess.h", "data"),
    "XPLMGetDataf": _sig("float", "XPLMDataRef inDataRef", "XPLMDataAccess.h", "data"),
    "XPLMGetDatad": _sig("double", "XPLMDataRef inDataRef", "XPLMDataAccess.h", "data"),
    "XPLMGetDatai_v": _sig("void", "XPLMDataRef inDataRef, int * outValues", "XPLMDataAccess.h", "data"),
    "XPLMGetDataf_v": _sig("void", "XPLMDataRef inDataRef, float * outValues", "XPLMDataAccess.h", "data"),
    "XPLMGetDatad_v": _sig("void", "XPLMDataRef inDataRef, double * outValues", "XPLMDataAccess.h", "data"),
    "XPLMGetDatavi": _sig(
        "int", "XPLMDataRef inDataRef, int * outValues, int inOffset, int inMax", "XPLMDataAccess.h", "data"
    ),
    "XPLMGetDatavf": _sig(
        "int", "XPLMDataRef inDataRef, float * outValues, int inOffset, int inMax", "XPLMDataAccess.h", "data"
    ),
    "XPLMGetDatavd": _sig(
        "int", "XPLMDataRef inDataRef, double * outValues, int inOffset, int inMax", "XPLMDataAccess.h", "data"
    ),
    "XPLMGetDatab": _sig(
        "int",
        "XPLMDataRef inDataRef, void * outValues, int inOffset, int inMaxBytes",
        "XPLMDataAccess.h",
        "data",
    ),
    "XPLMSetDatai": _sig("void", "XPLMDataRef inDataRef, int inValue", "XPLMDataAccess.h", "data"),
    "XPLMSetDataf": _sig("void", "XPLMDataRef inDataRef, float inValue", "XPLMDataAccess.h", "data"),
    "XPLMSetDatad": _sig("void", "XPLMDataRef inDataRef, double inValue", "XPLMDataAccess.h", "data"),
    "XPLMSetDatai_v": _sig("void", "XPLMDataRef inDataRef, int * inValues", "XPLMDataAccess.h", "data"),
    "XPLMSetDataf_v": _sig("void", "XPLMDataRef inDataRef, float * inValues", "XPLMDataAccess.h", "data"),
    "XPLMSetDatad_v": _sig("void", "XPLMDataRef inDataRef, double * inValues", "XPLMDataAccess.h", "data"),
    "XPLMSetDatavi": _sig(
        "void", "XPLMDataRef inDataRef, int * inValues, int inOffset, int inCount", "XPLMDataAccess.h", "data"
    ),
    "XPLMSetDatavf": _sig(
        "void", "XPLMDataRef inDataRef, float * inValues, int inOffset, int inCount", "XPLMDataAccess.h", "data"
    ),
    "XPLMSetDatavd": _sig(
        "void", "XPLMDataRef inDataRef, double * inValues, int inOffset, int inCount", "XPLMDataAccess.h", "data"
    ),
    "XPLMSetDatab": _sig(
        "void",
        "XPLMDataRef inDataRef, void * inValues, int inOffset, int inCount",
        "XPLMDataAccess.h",
        "data",
    ),
    "XPLMRegisterDataAccessor": _sig(
        "XPLMDataRef",
        "const char * inDataName, XPLMDataTypeID inDataType, int inIsWritable, "
        "XPLMGetDatai_f inReadInt, XPLMSetDatai_f inWriteInt, "
        "XPLMGetDataf_f inReadFloat, XPLMSetDataf_f inWriteFloat, "
        "XPLMGetDatad_f inReadDouble, XPLMSetDatad_f inWriteDouble, "
        "XPLMGetDatavi_f inReadIntArray, XPLMSetDatavi_f inWriteIntArray, "
        "XPLMGetDatavf_f inReadFloatArray, XPLMSetDatavf_f inWriteFloatArray, "
        "XPLMGetDatab_f inReadData, XPLMSetDatab_f inWriteData, void * inReadRefcon, void * inWriteRefcon",
        "XPLMDataAccess.h",
        "data",
    ),
    "XPLMUnregisterDataAccessor": _sig(
        "void", "XPLMDataRef inDataRef", "XPLMDataAccess.h", "data"
    ),
    "XPLMShareData": _sig(
        "int",
        "const char * inDataName, XPLMDataTypeID inDataType, XPLMDataChanged_f inNotification, void * inRefcon",
        "XPLMDataAccess.h",
        "data",
    ),
    "XPLMUnshareData": _sig(
        "int",
        "const char * inDataName, XPLMDataTypeID inDataType, XPLMDataChanged_f inNotification, void * inRefcon",
        "XPLMDataAccess.h",
        "data",
    ),

    # XPLMUtilities.h
    "XPLMGetSystemPath": _sig("void", "char * outSystemPath", "XPLMUtilities.h", "utility"),
    "XPLMGetPrefsPath": _sig("void", "char * outPrefsPath", "XPLMUtilities.h", "utility"),
    "XPLMGetDirectorySeparator": _sig("const char *", "void", "XPLMUtilities.h", "utility"),
    "XPLMGetVersions": _sig(
        "void", "int * outXPlaneVersion, int * outXPLMVersion, XPLMHostID * outHostID", "XPLMUtilities.h", "utility"
    ),
    "XPLMGetLanguage": _sig("XPLMLanguageCode", "void", "XPLMUtilities.h", "utility"),
    "XPLMDebugString": _sig("void", "const char * inString", "XPLMUtilities.h", "utility"),
    "XPLMSpeakString": _sig("void", "const char * inString", "XPLMUtilities.h", "utility"),
    "XPLMGetElapsedTime": _sig("float", "void", "XPLMUtilities.h", "utility"),
    "XPLMGetCycleNumber": _sig("int", "void", "XPLMUtilities.h", "utility"),
    "XPLMGetFrameTime": _sig("float", "void", "XPLMUtilities.h", "utility"),
    "XPLMGetMouseLocation": _sig("void", "int * outX, int * outY", "XPLMUtilities.h", "utility"),
    "XPLMGetMouseLocationGlobal": _sig("void", "int * outX, int * outY", "XPLMUtilities.h", "utility"),
    "XPLMGetScreenSize": _sig("void", "int * outWidth, int * outHeight", "XPLMUtilities.h", "utility"),
    "XPLMGetScreenBoundsGlobal": _sig(
        "void", "int * outLeft, int * outTop, int * outRight, int * outBottom", "XPLMUtilities.h", "utility"
    ),
    "XPLMGetOSVersion": _sig("void", "int * outMajor, int * outMinor", "XPLMUtilities.h", "utility"),
    "XPLMGetKeyboardState": _sig("void", "char * outKeys", "XPLMUtilities.h", "utility"),
    "XPLMGetVirtualKeyDescription": _sig("const char *", "char inVirtualKey", "XPLMUtilities.h", "utility"),
    "XPLMRegisterKeySniffer": _sig(
        "int",
        "XPLMKeySniffer_f inCallback, int inBeforeWidgets, void * inRefcon",
        "XPLMUtilities.h",
        "utility",
    ),
    "XPLMUnregisterKeySniffer": _sig(
        "int",
        "XPLMKeySniffer_f inCallback, int inBeforeWidgets, void * inRefcon",
        "XPLMUtilities.h",
        "utility",
    ),
    "XPLMSetErrorCallback": _sig("void", "XPLMError_f inCallback", "XPLMUtilities.h", "utility"),
    "XPLMGetErrorString": _sig("const char *", "int inErrorCode", "XPLMUtilities.h", "utility"),
    "XPLMFindCommand": _sig("XPLMCommandRef", "const char * inName", "XPLMUtilities.h", "command"),
    "XPLMCommandBegin": _sig("void", "XPLMCommandRef inCommand", "XPLMUtilities.h", "command"),
    "XPLMCommandEnd": _sig("void", "XPLMCommandRef inCommand", "XPLMUtilities.h", "command"),
    "XPLMCommandOnce": _sig("void", "XPLMCommandRef inCommand", "XPLMUtilities.h", "command"),
    "XPLMRegisterCommandHandler": _sig(
        "XPLMCommandRef",
        "XPLMCommandRef inCommand, XPLMCommandCallback_f inHandler, int inBefore, void * inRefcon",
        "XPLMUtilities.h",
        "command",
    ),
    "XPLMUnregisterCommandHandler": _sig(
        "void",
        "XPLMCommandRef inCommand, XPLMCommandCallback_f inHandler, int inBefore, void * inRefcon",
        "XPLMUtilities.h",
        "command",
    ),
    "XPLMGetFirstNavAid": _sig("XPLMNavRef", "void", "XPLMNavigation.h", "nav"),
    "XPLMGetNextNavAid": _sig("XPLMNavRef", "XPLMNavRef inNavAid", "XPLMNavigation.h", "nav"),
    "XPLMFindFirstNavAidOfType": _sig("XPLMNavRef", "XPLMNavType inType", "XPLMNavigation.h", "nav"),
    "XPLMFindLastNavAidOfType": _sig("XPLMNavRef", "XPLMNavType inType", "XPLMNavigation.h", "nav"),
    "XPLMFindNavAid": _sig(
        "XPLMNavRef",
        "const char * inNameFragment, const char * inIDFragment, XPLMNavType * inType, "
        "float * inLatitude, float * inLongitude, int * inFrequency",
        "XPLMNavigation.h",
        "nav",
    ),
    "XPLMGetNavAidInfo": _sig(
        "void",
        "XPLMNavRef inRef, XPLMNavType * outType, float * outLatitude, float * outLongitude, "
        "float * outHeight, int * outFrequency, char * outID, char * outName, char * outReg",
        "XPLMNavigation.h",
        "nav",
    ),
    "XPLMGetLocalToWorldTransform": _sig(
        "void", "float * outMatrix", "XPLMUtilities.h", "utility"
    ),

    # XPLMProcessing.h
    "XPLMRegisterFlightLoopCallback": _sig(
        "XPLMFlightLoopID",
        "XPLMFlightLoop_f inFlightLoop, float inInterval, void * inRefcon",
        "XPLMProcessing.h",
        "processing",
    ),
    "XPLMUnregisterFlightLoopCallback": _sig(
        "void", "XPLMFlightLoop_f inFlightLoop, void * inRefcon", "XPLMProcessing.h", "processing"
    ),
    "XPLMSetFlightLoopCallbackInterval": _sig(
        "void",
        "XPLMFlightLoop_f inFlightLoop, float inInterval, int inRelativeToNow, void * inRefcon",
        "XPLMProcessing.h",
        "processing",
    ),
    "XPLMCreateFlightLoop": _sig(
        "XPLMFlightLoopID", "XPLMCreateFlightLoop_t * inParams", "XPLMProcessing.h", "processing"
    ),
    "XPLMDestroyFlightLoop": _sig("void", "XPLMFlightLoopID inFlightLoopID", "XPLMProcessing.h", "processing"),
    "XPLMScheduleFlightLoop": _sig(
        "void", "XPLMFlightLoopID inFlightLoopID, float inInterval, int inRelativeToNow", "XPLMProcessing.h", "processing"
    ),

    # XPLMDisplay.h
    "XPLMCreateWindowEx": _sig(
        "XPLMWindowID", "XPLMCreateWindow_t * inParams", "XPLMDisplay.h", "display"
    ),
    "XPLMCreateWindow": _sig(
        "XPLMWindowID",
        "int inLeft, int inTop, int inRight, int inBottom, int inVisible, "
        "XPLMDrawWindow_f inDrawCallback, XPLMHandleKey_f inKeyCallback, "
        "XPLMHandleMouseClick_f inMouseCallback, XPLMHandleCursor_f inCursorCallback, void * inRefcon",
        "XPLMDisplay.h",
        "display",
    ),
    "XPLMDestroyWindow": _sig("void", "XPLMWindowID inWindowID", "XPLMDisplay.h", "display"),
    "XPLMGetWindowGeometry": _sig(
        "void",
        "XPLMWindowID inWindowID, int * outLeft, int * outTop, int * outRight, int * outBottom",
        "XPLMDisplay.h",
        "display",
    ),
    "XPLMSetWindowGeometry": _sig(
        "void", "XPLMWindowID inWindowID, int inLeft, int inTop, int inRight, int inBottom", "XPLMDisplay.h", "display"
    ),
    "XPLMGetWindowGeometryOS": _sig(
        "void",
        "XPLMWindowID inWindowID, int * outLeft, int * outTop, int * outRight, int * outBottom",
        "XPLMDisplay.h",
        "display",
    ),
    "XPLMSetWindowPositioningMode": _sig(
        "void", "XPLMWindowID inWindowID, XPLMWindowPositioningMode inMode, int inMonitorIndex", "XPLMDisplay.h", "display"
    ),
    "XPLMSetWindowTitle": _sig("void", "XPLMWindowID inWindowID, const char * inWindowTitle", "XPLMDisplay.h", "display"),
    "XPLMGetWindowIsVisible": _sig("int", "XPLMWindowID inWindowID", "XPLMDisplay.h", "display"),
    "XPLMSetWindowIsVisible": _sig("void", "XPLMWindowID inWindowID, int inIsVisible", "XPLMDisplay.h", "display"),
    "XPLMGetWindowRefCon": _sig("void *", "XPLMWindowID inWindowID", "XPLMDisplay.h", "display"),
    "XPLMSetWindowRefCon": _sig("void", "XPLMWindowID inWindowID, void * inRefcon", "XPLMDisplay.h", "display"),
    "XPLMRegisterDrawCallback": _sig(
        "int",
        "XPLMDrawCallback_f inCallback, int inPhase, int inWantsBefore, void * inRefcon",
        "XPLMDisplay.h",
        "display",
    ),
    "XPLMUnregisterDrawCallback": _sig(
        "int",
        "XPLMDrawCallback_f inCallback, int inPhase, int inWantsBefore, void * inRefcon",
        "XPLMDisplay.h",
        "display",
    ),
    "XPLMWorldToLocal": _sig(
        "void",
        "double inLatitude, double inLongitude, double inAltitude, double * outX, double * outY, double * outZ",
        "XPLMGraphics.h",
        "graphics",
    ),
    "XPLMLocalToWorld": _sig(
        "void",
        "double inX, double inY, double inZ, double * outLatitude, double * outLongitude, double * outAltitude",
        "XPLMGraphics.h",
        "graphics",
    ),
    "XPLMDrawString": _sig(
        "void",
        "float * inColorRGB, const char * inChar, int * inStartOffset, int inPixelOffset, "
        "int inPixelY, XPLMFontID inFontID",
        "XPLMGraphics.h",
        "graphics",
    ),
    "XPLMDrawTranslucentDarkBox": _sig("void", "int inLeft, int inTop, int inRight, int inBottom", "XPLMGraphics.h", "graphics"),

    # XPLMPlanes.h
    "XPLMGetNthAircraftModel": _sig(
        "void", "int inIndex, char * outFileName, char * outPath", "XPLMPlanes.h", "planes"
    ),
    "XPLMCountAircraft": _sig(
        "void", "int * outTotalAircraft, int * outActiveAircraft, XPLMPluginID * outController", "XPLMPlanes.h", "planes"
    ),
    "XPLMGetUsersAircraft": _sig("void", "const char * inPath", "XPLMPlanes.h", "planes"),
    "XPLMAcquirePlanes": _sig(
        "int", "char ** inAircraft, XPLMPlanesAvailable_f inCallback, void * inRefcon", "XPLMPlanes.h", "planes"
    ),
    "XPLMReleasePlanes": _sig("void", "void", "XPLMPlanes.h", "planes"),

    # XPLMMenus.h
    "XPLMCreateMenu": _sig(
        "XPLMMenuID",
        "const char * inName, XPLMMenuID inParentMenu, int inParentItem, XPLMMenuHandler_f inHandler, void * inMenuRef",
        "XPLMMenus.h",
        "menu",
    ),
    "XPLMDestroyMenu": _sig("void", "XPLMMenuID inMenuID", "XPLMMenus.h", "menu"),
    "XPLMAppendMenuItem": _sig(
        "int", "XPLMMenuID inMenu, const char * inItemName, void * inItemRef, int inForceEnglish", "XPLMMenus.h", "menu"
    ),
    "XPLMAppendMenuSeparator": _sig("void", "XPLMMenuID inMenu", "XPLMMenus.h", "menu"),
    "XPLMFindPluginsMenu": _sig("XPLMMenuID", "void", "XPLMMenus.h", "menu"),
    "XPLMFindAircraftMenu": _sig("XPLMMenuID", "void", "XPLMMenus.h", "menu"),
    "XPLMGetMenus": _sig("XPLMMenuID", "int inIndex", "XPLMMenus.h", "menu"),
    "XPLMSetMenuItemName": _sig(
        "void", "XPLMMenuID inMenu, int inIndex, const char * inItemName, int inForceEnglish", "XPLMMenus.h", "menu"
    ),
    "XPLMCheckMenuItem": _sig("void", "XPLMMenuID inMenu, int inIndex, XPLMMenuCheck inCheck", "XPLMMenus.h", "menu"),
    "XPLMCheckMenuItemState": _sig(
        "void", "XPLMMenuID inMenu, int inIndex, XPLMMenuCheck * outCheck", "XPLMMenus.h", "menu"
    ),
    "XPLMSetActiveMenuItemIndex": _sig("void", "XPLMMenuID inMenu, int inIndex", "XPLMMenus.h", "menu"),

    # XPWidgets.h
    "XPCreateWidget": _sig(
        "XPWidgetID",
        "int inLeft, int inTop, int inRight, int inBottom, int inVisible, const char * inDescriptor, "
        "int inIsRoot, XPWidgetID inContainer, XPWidgetClass inClass",
        "XPWidgets.h",
        "widget",
    ),
    "XPCreateCustomWidget": _sig(
        "XPWidgetID",
        "int inLeft, int inTop, int inRight, int inBottom, int inVisible, const char * inDescriptor, "
        "int inIsRoot, XPWidgetID inContainer, XPWidgetClass inClass, XPWidgetFunc_t inCallback",
        "XPWidgets.h",
        "widget",
    ),
    "XPDestroyWidget": _sig("void", "XPWidgetID inWidget, int inDestroyChildren", "XPWidgets.h", "widget"),
    "XPSetWidgetProperty": _sig(
        "void", "XPWidgetID inWidget, XPWidgetPropertyID inProperty, intptr_t inValue", "XPWidgets.h", "widget"
    ),
    "XPGetWidgetProperty": _sig(
        "intptr_t", "XPWidgetID inWidget, XPWidgetPropertyID inProperty, int * inExists", "XPWidgets.h", "widget"
    ),
    "XPAddWidgetCallback": _sig("void", "XPWidgetID inWidget, XPWidgetFunc_t inCallback", "XPWidgets.h", "widget"),
    "XPGetWidgetDescriptor": _sig(
        "void", "XPWidgetID inWidget, char * outDescriptor, int inMaxLength", "XPWidgets.h", "widget"
    ),
    "XPSetWidgetDescriptor": _sig("void", "XPWidgetID inWidget, const char * inDescriptor", "XPWidgets.h", "widget"),
    "XPGetWidgetGeometry": _sig(
        "void", "XPWidgetID inWidget, int * outLeft, int * outTop, int * outRight, int * outBottom", "XPWidgets.h", "widget"
    ),
    "XPSetWidgetGeometry": _sig(
        "void", "XPWidgetID inWidget, int inLeft, int inTop, int inRight, int inBottom", "XPWidgets.h", "widget"
    ),
    "XPGetWidgetUnderlyingWindow": _sig("XPLMWindowID", "XPWidgetID inWidget", "XPWidgets.h", "widget"),
    "XPFindWidget": _sig(
        "XPWidgetID", "XPWidgetID inRoot, const char * inDescriptor", "XPWidgets.h", "widget"
    ),
    "XPHideWidget": _sig("void", "XPWidgetID inWidget, int inHide", "XPWidgets.h", "widget"),
    "XPShowWidget": _sig("void", "XPWidgetID inWidget, int inShow", "XPWidgets.h", "widget"),
}

#: Return types keyed by imported function name. The rewriter uses this table to
#: type values returned by XPLM imports.
RETURN_TYPES: dict[str, str] = {name: sig.returns for name, sig in XPLM_FUNCTIONS.items()}

#: Ghidra C type artifact -> C++17 standard type.
GHIDRA_TYPE_MAP: dict[str, str] = {
    "undefined8": "uint64_t",
    "undefined4": "uint32_t",
    "undefined2": "uint16_t",
    "undefined1": "uint8_t",
    "undefined": "uint8_t",
    "uint": "unsigned int",
    "ushort": "unsigned short",
    "ulong": "unsigned long",
    "longlong": "long long",
    "ulonglong": "unsigned long long",
    "code": "void",
    "byte": "uint8_t",
    "word": "uint16_t",
    "dword": "uint32_t",
    "qword": "uint64_t",
    "BOOL": "int",
    "TRUE": "1",
    "FALSE": "0",
}

#: Tokens that must never survive into the generated C++ source.
DECOMPILER_ARTIFACTS: tuple[str, ...] = (
    "CONCAT44",
    "CONCAT22",
    "CONCAT13",
    "SUB84",
    "SUB168",
    "SUB41",
    "__PAIR__",
    "undefined8",
    "undefined4",
    "undefined2",
    "undefined1",
    "param_1",
    "param_2",
    "param_3",
    "unaff_",
    "in_stack_",
    "in_EAX",
    "in_RAX",
    "FUN_",
    "DAT_",
    "uRam",
    "sRam",
    "extraout_",
    "SUB4",
    "code *",
    "&DAT_",
)

#: The headers that generated code may include, in dependency order.
SDK_HEADERS: tuple[str, ...] = (
    "XPLMDefs.h",
    "XPLMPlugin.h",
    "XPLMDataAccess.h",
    "XPLMProcessing.h",
    "XPLMUtilities.h",
    "XPLMDisplay.h",
    "XPLMGraphics.h",
    "XPLMMenus.h",
    "XPLMNavigation.h",
    "XPLMPlanes.h",
    "XPLMScenery.h",
    "XPLMInstance.h",
    "XPLMWeather.h",
    "XPLMSound.h",
    "XPWidgets.h",
    "XPStandardWidgets.h",
)

#: Functions grouped by the header they need when generated code calls them.
HEADER_HINTS: dict[str, tuple[str, ...]] = {
    "XPLMDisplay.h": (
        "XPLMCreateWindow", "XPLMCreateWindowEx", "XPLMDestroyWindow", "XPLMGetWindow",
        "XPLMSetWindow", "XPLMRegisterDrawCallback", "XPLMUnregisterDrawCallback",
        "XPLMSetWindowPositioningMode",
    ),
    "XPLMGraphics.h": (
        "XPLMWorldToLocal", "XPLMLocalToWorld", "XPLMDrawString", "XPLMDrawTranslucentDarkBox",
        "XPLMSetGraphicsState", "XPLMBindTexture2d", "XPLMGenerateTextureNumbers",
    ),
    "XPLMMenus.h": ("XPLMCreateMenu", "XPLMDestroyMenu", "XPLMAppendMenu", "XPLMFindPluginsMenu", "XPLMCheckMenu"),
    "XPLMNavigation.h": ("XPLMGetFirstNavAid", "XPLMFindNavAid", "XPLMGetNavAidInfo", "XPLMFindFirstNavAidOfType"),
    "XPLMPlanes.h": ("XPLMGetNthAircraftModel", "XPLMCountAircraft", "XPLMAcquirePlanes", "XPLMReleasePlanes"),
    "XPLMScenery.h": ("XPLMLoadObject", "XPLMUnloadObject", "XPLMDrawObjects", "XPLMCreateInstance"),
    "XPLMInstance.h": ("XPLMCreateInstance", "XPLMDestroyInstance", "XPLMInstanceSetPosition"),
    "XPLMWeather.h": ("XPLMGetMETARForAirport", "XPLMGetWeatherAtLocation"),
    "XPLMSound.h": ("XPLMPlayPCMArray",),
    "XPWidgets.h": ("XPCreateWidget", "XPCreateCustomWidget", "XPDestroyWidget", "XPSetWidget", "XPGetWidget"),
    "XPStandardWidgets.h": ("XPCreateStandardWidget",),
}


_TYPE_HEADERS: dict[str, str] = {
    "XPLMWindowID": "XPLMDisplay.h",
    "XPLMWindowPositioningMode": "XPLMDisplay.h",
    "XPLMCommandRef": "XPLMUtilities.h",
    "XPLMDataRef": "XPLMDataAccess.h",
    "XPLMDataTypeID": "XPLMDataAccess.h",
    "XPLMDataChanged_f": "XPLMDataAccess.h",
    "XPLMFlightLoopID": "XPLMProcessing.h",
    "XPLMNavRef": "XPLMNavigation.h",
    "XPLMNavType": "XPLMNavigation.h",
    "XPLMMenuID": "XPLMMenus.h",
    "XPLMPluginID": "XPLMPlugin.h",
    "XPLMHostID": "XPLMUtilities.h",
    "XPLMLanguageCode": "XPLMUtilities.h",
    "XPLMFontID": "XPLMGraphics.h",
    "XPLMObjectRef": "XPLMScenery.h",
    "XPLMInstanceRef": "XPLMInstance.h",
    "XPWidgetID": "XPWidgets.h",
    "XPWidgetClass": "XPWidgets.h",
    "XPWidgetPropertyID": "XPWidgets.h",
    "XPWidgetFunc_t": "XPWidgets.h",
}


def type_header(name: str) -> str | None:
    """Return the header that defines an SDK type such as ``XPLMWindowID``."""

    return _TYPE_HEADERS.get(name)


def get_signature(name: str) -> Signature | None:
    """Return the SDK signature for ``name``, if xpl-forge knows it."""

    return XPLM_FUNCTIONS.get(name)


def return_type(name: str) -> str | None:
    """Return the SDK return type for ``name``, or ``None`` when unknown."""

    signature = XPLM_FUNCTIONS.get(name)
    return signature.returns if signature else None


def header_for(name: str) -> str | None:
    """Return the SDK header that declares ``name``, if it is known."""

    signature = XPLM_FUNCTIONS.get(name)
    if signature:
        return signature.header
    for header, names in HEADER_HINTS.items():
        if any(name.startswith(prefix) or name == prefix for prefix in names):
            return header
    return None


def prototype_for(name: str) -> str | None:
    """Return a one-line prototype such as ``XPLMDataRef XPLMFindDataRef(const char *)``."""

    signature = XPLM_FUNCTIONS.get(name)
    if not signature:
        return None
    params = signature.params if signature.params.strip() else "void"
    return f"{signature.returns} {name}({params})"


def prompt_table(names: Iterable[str] | None = None) -> str:
    """Build a compact signature table for LLM prompts and reports."""

    if names is None:
        selected = sorted(XPLM_FUNCTIONS)
    else:
        selected = sorted({name for name in names if name in XPLM_FUNCTIONS})
    lines: list[str] = []
    for name in selected:
        signature = XPLM_FUNCTIONS[name]
        lines.append(f"- {signature.returns} {name}({signature.params}); // {signature.header}")
    return "\n".join(lines)


def entry_point_prompt() -> str:
    """Return the five required entry points as a prompt table."""

    return "\n".join(
        f"- {entry.returns} {entry.name}({entry.params}); // {entry.description}"
        for entry in ENTRY_POINTS.values()
    )


# ---------------------------------------------------------------------------
# SDK discovery
# ---------------------------------------------------------------------------

SDK_PLUGIN_HEADER = Path("CHeaders/XPLM/XPLMPlugin.h")


@dataclass(frozen=True)
class SDKLocation:
    root: Path
    source: str


def iter_sdk_roots(directory: Path) -> Iterator[Path]:
    """Find SDK roots beneath a managed directory or freshly unpacked ZIP."""
    for current, subdirectories, _files in os.walk(directory):
        root = Path(current)
        if (root / SDK_PLUGIN_HEADER).is_file():
            yield root
        subdirectories[:] = sorted(
            (name for name in subdirectories if not name.startswith(".")), reverse=True
        )


def _configured_sdk_root(value: str | Path) -> Path | None:
    root = Path(value).expanduser()
    for directory in (root, root / "SDK"):
        if (directory / SDK_PLUGIN_HEADER).is_file():
            return directory.resolve()
    if any((directory / "XPLMPlugin.h").is_file() for directory in find_sdk_include_dirs(root)):
        return root.resolve()
    return None


def _common_sdk_paths() -> list[Path]:
    windows_paths = [Path("C:/X-Plane-SDK"), Path("C:/X-Plane SDK")] if os.name == "nt" else []
    return [*windows_paths, Path.home() / "X-Plane-SDK", Path("/opt/X-Plane-SDK")]


def find_sdk(sdk_dir: str | Path | None = None) -> SDKLocation | None:
    """Locate the configured SDK, then a managed SDK, then a local SDK."""
    managed = (config_path().parent / "sdk").resolve()
    configured = sdk_dir or read_config().get("sdk_dir")
    if configured:
        root = _configured_sdk_root(str(configured))
        if root:
            source = "installed" if root.is_relative_to(managed) else "configured"
            return SDKLocation(root, source)

    root = next(iter_sdk_roots(managed), None)
    if root:
        return SDKLocation(root.resolve(), "installed")

    for directory in _common_sdk_paths():
        root = _configured_sdk_root(directory)
        if root:
            return SDKLocation(root, "auto-detected")
    environment = os.environ.get("XPLANE_SDK_DIR", "").strip()
    root = _configured_sdk_root(environment) if environment else None
    return SDKLocation(root, "configured") if root else None


def resolve_sdk_dir(sdk_dir: str | Path | None) -> Path | None:
    """Preserve explicit paths and discover a default when no path is given."""
    if sdk_dir:
        root = Path(sdk_dir).expanduser()
        return root.resolve() if root.exists() else root
    location = find_sdk()
    return location.root if location else None


def find_sdk_include_dirs(sdk_dir: str | Path | None) -> list[Path]:
    """Return existing XPLM/XPWidgets include directories under ``sdk_dir``.

    Handles the three common SDK layouts::
        <sdk>/CHeaders/XPLM
        <sdk>/SDK/CHeaders/XPLM
        <sdk>/include/XPLM
    """

    root = resolve_sdk_dir(sdk_dir)
    if root is None:
        return []
    candidates = [
        root / "CHeaders" / "XPLM",
        root / "CHeaders" / "Widgets",
        root / "SDK" / "CHeaders" / "XPLM",
        root / "SDK" / "CHeaders" / "Widgets",
        root / "include" / "XPLM",
        root / "include" / "Widgets",
        root / "XPLM",
        root / "Widgets",
    ]
    result: list[Path] = []
    for candidate in candidates:
        if candidate.is_dir() and candidate not in result:
            result.append(candidate)
    return result


_PROTOTYPE_RE = re.compile(
    r"^\s*(?:PLUGIN_API\s+)?([A-Za-z_][A-Za-z0-9_\s\*]*?)\s+(XPLM[A-Za-z0-9_]+|XP[A-Z][A-Za-z0-9_]+)\s*"
    r"\(([^;{}]*)\)\s*;",
    re.MULTILINE,
)


def load_header_signatures(sdk_dir: str | Path | None) -> dict[str, str]:
    """Parse real SDK headers into ``name -> "return name(params)"`` strings.

    Malformed or multi-line prototypes are skipped; the built-in table remains
    the fallback. This keeps the rewriter aligned with the exact SDK version in
    use without adding a C parser dependency.
    """

    signatures: dict[str, str] = {}
    for include_dir in find_sdk_include_dirs(sdk_dir):
        for header in sorted(include_dir.glob("*.h")):
            try:
                text = read_text(header)
            except OSError:
                continue
            for match in _PROTOTYPE_RE.finditer(text):
                returns = " ".join(match.group(1).split())
                name = match.group(2)
                params = " ".join(match.group(3).split()) or "void"
                if name in ENTRY_POINTS or name in XPLM_FUNCTIONS:
                    signatures[name] = f"{returns} {name}({params})"
    return signatures
