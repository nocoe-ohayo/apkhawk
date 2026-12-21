from __future__ import annotations

from .models import Component, ElementNode, Manifest, as_int

_COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


def manifest_from_tree(root: ElementNode) -> Manifest:
    if root.name != "manifest":
        raise ValueError(f"expected <manifest> root, got <{root.name}>")
    m = Manifest(
        package=str(root.attrs.get("package") or ""),
        version_code=str(root.attrs.get("versionCode") or ""),
        version_name=str(root.attrs.get("versionName") or ""),
    )

    sdk = root.first("uses-sdk")
    if sdk is not None:
        m.min_sdk = as_int(sdk.attrs.get("minSdkVersion"))
        m.target_sdk = as_int(sdk.attrs.get("targetSdkVersion"))
        m.max_sdk = as_int(sdk.attrs.get("maxSdkVersion"))

    for tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
        for el in root.find_all(tag):
            name = str(el.attrs.get("name") or "")
            if name:
                m.permissions.append(name)
                m.permission_details.append({"name": name, **{k: str(v) for k, v in el.attrs.items()}})

    for el in root.find_all("permission"):
        m.defined_permissions.append({k: str(v) for k, v in el.attrs.items()})

    for el in root.find_all("uses-feature"):
        name = str(el.attrs.get("name") or "")
        if name:
            m.features.append(name)

    app = root.first("application")
    if app is not None:
        m.application = dict(app.attrs)
        for child in app.children:
            if child.name in _COMPONENT_TAGS:
                m.components.append(_component(child))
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
    return m


def _component(el: ElementNode) -> Component:
    comp = Component(
        kind=el.name,
        name=str(el.attrs.get("name") or el.attrs.get("targetActivity") or "(unnamed)"),
        attrs=dict(el.attrs),
    )
    for filt in el.find_all("intent-filter"):
        comp.has_intent_filter = True
        for action in filt.find_all("action"):
            if action.attrs.get("name"):
                comp.actions.append(str(action.attrs["name"]))
        for category in filt.find_all("category"):
            if category.attrs.get("name"):
                comp.categories.append(str(category.attrs["name"]))
        for data in filt.find_all("data"):
            if data.attrs.get("scheme"):
                comp.data_schemes.append(str(data.attrs["scheme"]))
    return comp
