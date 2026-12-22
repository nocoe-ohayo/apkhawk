from __future__ import annotations

from .models import Component, ElementNode, Manifest, as_bool, as_int

_COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")

# Application flags where any copy saying "true" is the reading that
# matters when a crafted manifest repeats <application> (the first
# copy used to win outright, so a clean first element hid a
# debuggable second one and all its components).
_DANGER_TRUE_APP_ATTRS = {
    "debuggable", "testOnly", "usesCleartextTraffic",
    "requestLegacyExternalStorage", "extractNativeLibs", "allowBackup",
}


def manifest_from_tree(root: ElementNode) -> Manifest:
    if root.name != "manifest":
        raise ValueError(f"expected <manifest> root, got <{root.name}>")
    m = Manifest(
        package=str(root.attrs.get("package") or ""),
        version_code=str(root.attrs.get("versionCode") or ""),
        version_name=str(root.attrs.get("versionName") or ""),
        shared_user_id=str(root.attrs.get("sharedUserId") or ""),
        shared_user_max_sdk=as_int(
            root.attrs.get("sharedUserMaxSdkVersion")),
        install_location=root.attrs.get("installLocation"),
    )

    # Repeated <uses-sdk>: take the oldest reading of each level.
    # Legacy behaviour follows the lowest targetSdk anyone declared,
    # and supported devices start at the lowest minSdk.
    for sdk in root.find_all("uses-sdk"):
        for attr, field in (("minSdkVersion", "min_sdk"),
                            ("targetSdkVersion", "target_sdk")):
            value = as_int(sdk.attrs.get(attr))
            if value is not None:
                current = getattr(m, field)
                setattr(m, field, value if current is None
                        else min(current, value))
        max_sdk = as_int(sdk.attrs.get("maxSdkVersion"))
        if max_sdk is not None:
            m.max_sdk = max_sdk if m.max_sdk is None \
                else max(m.max_sdk, max_sdk)
    if m.target_sdk is None and m.min_sdk is not None:
        # Platform default: targetSdkVersion defaults to
        # minSdkVersion. Treating it as "unknown" flagged implicit
        # exporting / exported providers / cleartext defaults on
        # minSdk-34 apps that never had those behaviours.
        m.target_sdk = m.min_sdk

    for tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
        for el in root.find_all(tag):
            name = str(el.attrs.get("name") or "")
            if not name:
                continue
            max_sdk = as_int(el.attrs.get("maxSdkVersion"))
            if max_sdk is not None and m.min_sdk is not None \
                    and max_sdk < m.min_sdk:
                # Never granted on any device this app installs on;
                # flagging it is a false positive (the classic
                # WRITE_EXTERNAL_STORAGE maxSdkVersion=28 pattern,
                # once minSdk moves past it).
                continue
            if name not in m.permissions:
                # Duplicates are one permission; counting a repeated
                # CAMERA five times made AH021 fire on its own.
                m.permissions.append(name)
            m.permission_details.append(
                {"name": name, **{k: str(v) for k, v in el.attrs.items()}})

    for el in root.find_all("permission"):
        m.defined_permissions.append({k: str(v) for k, v in el.attrs.items()})

    for el in root.find_all("permission-tree"):
        m.permission_trees.append(
            {k: str(v) for k, v in el.attrs.items()})

    for el in root.find_all("instrumentation"):
        m.instrumentations.append(
            {k: str(v) for k, v in el.attrs.items()})

    for queries in root.find_all("queries"):
        for intent in queries.find_all("intent"):
            entry = {"actions": [], "categories": [],
                     "schemes": [], "hosts": []}
            for action in intent.find_all("action"):
                if action.attrs.get("name"):
                    entry["actions"].append(
                        str(action.attrs["name"]))
            for category in intent.find_all("category"):
                if category.attrs.get("name"):
                    entry["categories"].append(
                        str(category.attrs["name"]))
            for data in intent.find_all("data"):
                if data.attrs.get("scheme"):
                    entry["schemes"].append(
                        str(data.attrs["scheme"]).lower())
                if data.attrs.get("host"):
                    entry["hosts"].append(
                        str(data.attrs["host"]))
            m.queries_intents.append(entry)

    for el in root.find_all("uses-feature"):
        name = str(el.attrs.get("name") or "")
        if name and name not in m.features:
            m.features.append(name)

    applications = root.find_all("application")
    for app in applications:
        nsc = app.attrs.get("networkSecurityConfig")
        if nsc and str(nsc) not in m.network_security_configs:
            m.network_security_configs.append(str(nsc))
        for kind in ("fullBackupContent", "dataExtractionRules"):
            ref = app.attrs.get(kind)
            # true/false are not files; the scanner only chases
            # @xml/... and binary resource ids.
            if ref is not None and as_bool(ref) is None:
                pair = (kind, str(ref))
                if pair not in m.backup_rule_refs:
                    m.backup_rule_refs.append(pair)
        for key, value in app.attrs.items():
            if key not in m.application:
                m.application[key] = value
            elif key in _DANGER_TRUE_APP_ATTRS \
                    and as_bool(value) is True:
                m.application[key] = True
            elif key == "enabled" and as_bool(value) is True:
                m.application[key] = True
            elif key == "networkSecurityConfig" \
                    and not m.application.get(key):
                m.application[key] = value
            elif key in ("fullBackupContent", "dataExtractionRules") \
                    and as_bool(m.application.get(key)) is False \
                    and as_bool(value) is not False:
                # one copy says back up nothing, another ships rules:
                # the permissive copy is the one that matters
                m.application[key] = value
            elif key == "permission" and not str(value):
                # Weakest guard wins across copies.
                m.application[key] = value
        app_permission = app.attrs.get("permission")
        app_enabled = as_bool(app.attrs.get("enabled"))
        for child in app.children:
            if child.name == "profileable":
                m.profileable_entries.append(dict(child.attrs))
            if child.name in _COMPONENT_TAGS:
                comp = _component(child)
                # Per-copy context: a component from a disabled or
                # permission-guarded <application> copy keeps that
                # context even though the merged view is worst-case.
                if "permission" not in comp.attrs:
                    # Explicit even when empty, so checks don't fall
                    # back to another copy's guard (see below).
                    comp.attrs["permission"] = app_permission or ""
                if app_enabled is False:
                    comp.attrs["enabled"] = False
                m.components.append(comp)
    if len(applications) > 1:
        # Per-component permission context was injected above; a
        # single merged application-level guard would wrongly cover
        # components from the unguarded copy.
        m.application.pop("permission", None)
    for el in root.walk():
        if el.name == "meta-data" and el.attrs.get("name"):
            name = str(el.attrs["name"])
            m.meta_data.append(name)
            value = el.attrs.get("value")
            # Only string values: a typed int/bool meta-data is a
            # version code or a flag, not a credential. A resource
            # reference (android:resource=...) has no value here and
            # can't be resolved without resources.arsc.
            if isinstance(value, str) and value:
                m.meta_data_entries.append({"name": name, "value": value})
            # FileProvider paths live in a res/xml file the meta-data
            # points at with android:resource, not android:value.
            # AndroidX kept the old support-library meta-data name.
            if name == "android.support.FILE_PROVIDER_PATHS":
                ref = el.attrs.get("resource")
                if ref and str(ref) not in m.file_provider_refs:
                    m.file_provider_refs.append(str(ref))
    return m


def _component(el: ElementNode) -> Component:
    comp = Component(
        kind=el.name,
        name=str(el.attrs.get("name") or el.attrs.get("targetActivity") or "(unnamed)"),
        attrs=dict(el.attrs),
    )
    for prop in el.find_all("property"):
        if prop.attrs.get("name"):
            comp.properties.append(str(prop.attrs["name"]))
    for grant in el.find_all("grant-uri-permission"):
        comp.grant_uri_paths.append(dict(grant.attrs))
    for path_perm in el.find_all("path-permission"):
        comp.path_permissions.append(dict(path_perm.attrs))
    for filt in el.find_all("intent-filter"):
        comp.has_intent_filter = True
        entry: dict = {"actions": [], "categories": [],
                       "schemes": [], "hosts": [], "data": [],
                       # android:priority on the filter itself
                       # (AH128): OTP-stealer receivers race the
                       # real SMS app with priority=999.
                       "priority": as_int(filt.attrs.get("priority")),
                       "auto_verify": as_bool(
                           filt.attrs.get("autoVerify")) is True}
        for action in filt.find_all("action"):
            if action.attrs.get("name"):
                comp.actions.append(str(action.attrs["name"]))
                entry["actions"].append(str(action.attrs["name"]))
        for category in filt.find_all("category"):
            if category.attrs.get("name"):
                comp.categories.append(str(category.attrs["name"]))
                entry["categories"].append(str(category.attrs["name"]))
        for data in filt.find_all("data"):
            # Whole <data> element, not just scheme/host: AH141
            # grades host/port/path attributes Android ignores
            # when the filter never declares a scheme (or host).
            # Sibling <data> elements in one filter merge, so the
            # check needs every element, not the flat lists.
            entry["data"].append(
                {k: str(v) for k, v in data.attrs.items()})
            if data.attrs.get("scheme"):
                comp.data_schemes.append(str(data.attrs["scheme"]))
                entry["schemes"].append(str(data.attrs["scheme"]))
            if data.attrs.get("host"):
                entry["hosts"].append(str(data.attrs["host"]))
        comp.intent_filters.append(entry)
    return comp
