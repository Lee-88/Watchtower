# Cookie monitor

A cookie is a small record a browser keeps for a site. It can remember your sign-in, keep a basket together or help measure advertising. Even the instruction to leave you out of tracking can be stored in a cookie.

## Start with your browser profile

Choose a row in **Browser coverage**. Two people using the same browser can have separate profiles. Check the label before making changes. **Check now** asks for a new scan. Watchtower checks common Windows profile locations every minute and checks saved file timestamps about every five seconds.

### Saved, Live and Combined

**Saved** reads metadata from a profile file. **Live** receives changes from the optional add-on and can include session cookies. A browser may wait before writing to disk. Private windows, unusual storage formats and custom profile locations may be missing.

**Combined** joins matching Firefox observations when one live and one saved profile overlap sufficiently. The match is an estimate. Check the six-character extension code and source label. Cookies sharing a name can belong to separate containers or sites.

### Locked, busy or unavailable

Select the affected profile to see the reason above the inventory. A file lock means another program holds the file open. A busy database may be finishing work. Save your work, close the browser normally and choose **Check now**. Background tasks can keep it open.

**No cookie table** can be an old unused file. Try another profile. For **Access denied** or **Unsupported format**, use the browser’s own settings. Do not disable protections. An unavailable count is unknown.

## Understand the inventory

Search by site, name or purpose. **By site** groups records by their cookie domain. The domain can belong to an embedded advertising service rather than the page you visited. Open a site for individual records. Filter by impact or purpose, then choose a row.

### Purpose and privacy impact

- **High** includes recognisable advertising identifiers, fingerprinting matches and some long-lived advertising records.
- **Medium** includes many analytics and social services and some unclassified records with over 90 days remaining or cross-site settings.
- **Low** includes likely site functions, language choices and consent records. A sign-in cookie can still be sensitive.
- **Unknown** means there is too little evidence for a useful estimate.

Names and domain matches are clues. The rating cannot prove tracking, malware or a breach. **Get tracker list** downloads optional Disconnect categories after confirmation. Matching is local. The list is separately licensed for non-commercial use. **Refresh list** requests a newer copy.

### Creation, expiry and security flags

Creation is the time reported by the browser when available. First seen is when Watchtower noticed a record. **Session** means there is no fixed expiry time. Browsers may restore sessions.

**Secure** limits ordinary transmission to secure connections. **HttpOnly** restricts access by page scripts. **SameSite** helps control when a browser sends a cookie across sites. A partition can keep separate copies for different top-level sites. None of these fields tells you whether a business honours an opt-out.

## Watch an advertising choice

1. In the profile you use for the site, filter for **Privacy choice**. Select a relevant record and choose **Watch changes**. You can watch an advertising identifier too.
2. Make your choice on the service itself. For example, use Your Online Choices in that same browser profile. Verify the result there.
3. Check **Recent activity** for changes. Use **Watching** to return to your selected records, **Due in 7 days** for upcoming watched or choice expiries and **Returned** for records seen again after going missing.
4. Use **Review** to read notices. Marking them reviewed only clears those notices. Click **Cookie monitor** in the header to return to the previous list.

> **Worth remembering** An opt-out cookie disappearing might mean it expired, the browser cleared it or you changed profiles. A returning advertising cookie alone cannot tell you that personalised advertising resumed.

## Remove one or several cookies

For one record, open its details and choose **Remove cookie**. For several, hover over a row or use Tab and Space to select its checkbox. Choose **Rows** for 10, 20, 50, 100 or 200 entries. Larger pages scroll inside the list.

**Select all** covers the current filtered page, including rows below the scroll area. The list holds still during selection. **Cancel** clears the selection. Changing filters, page or profile also clears it.

### Before you confirm

Choose **Remove selected**. Check the names, domains and profiles. Confirm each source separately. Remove live entries before closing the browser for saved ones. Consent cookies deserve a second look. You can lose sign-ins, preferences and opt-outs.

Saved removal writes directly to the browser database. Keep a backup of important profile data. Close the browser normally if prompted and keep it closed until verification finishes. Watchtower does not close it for you. If the selection has changed, refresh and select again.

Live removals can partly succeed. Read the confirmed count before retrying. Sites can set cookies again. Watchtower does not block them.

## Optional live access and privacy

Choose **Optional live access** for the connection status and browser-specific setup. The add-on needs permission to see cookies across sites. The browser provides cookie objects. The extension discards values when preparing the metadata it sends to the desktop. Watchtower does not decrypt cookie values. Site names and identifiers can still be personal.

### Reconnect or disconnect

If the extension is installed, connect the current Watchtower version and follow the browser instructions to restart the extension. Firefox temporary add-ons disappear after a browser restart. Saved monitoring works independently. Use **Disconnect all browsers** to remove the desktop registrations, then remove the extension from each browser.

### What remains after closing

Up to 500 changes and 50 review items are held in memory. The watch file keeps hashed identifiers, watch flags, presence and times for up to 60,000 records, pruned after 30 days without observation. This is separate from the main history limit. See [Controls](controls.md) for file locations.

[Documentation](README.md) · [Sensor health](health.md)
