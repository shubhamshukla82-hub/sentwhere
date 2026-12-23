// Loads a token picked in the SentWhere panel. It is read from memory by id, never put in the address.
const id = new URLSearchParams(location.hash.slice(1)).get("t");
if (id) {
  const { tokens = [] } = await chrome.storage.session.get("tokens");
  const t = tokens.find((x) => x.id === id);
  if (t) {
    const kind = t.kind === "saml" ? "saml" : "jwt";
    document.getElementById(`tab-${kind}`).click();
    const box = document.getElementById(`${kind}-input`);
    box.value = t.value;
    box.dispatchEvent(new Event("input", { bubbles: true }));
  }
}
