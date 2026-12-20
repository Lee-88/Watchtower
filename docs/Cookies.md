# Cookie monitor · Watchtower 1.5

Open **Monitor → Cookie monitor**. Choose **Pop out** for a dedicated window. Browsing records can be personal. Keep the display private and review screenshots before sharing them.

## Browser coverage

Watchtower checks common Windows profile locations for Chrome, Edge, Brave, Chromium, Vivaldi, Opera, Opera GX, Arc, Firefox, Waterfox, LibreWolf and Zen under the current Windows account. Browser variants, portable installations, custom profile locations and private windows can be missed. A detected folder can remain after uninstalling a browser. Some sources may be unavailable even when the browser works normally.

Monitoring reads metadata. A confirmed saved removal writes directly to the selected browser database. Keep a current backup of important profile data. Review the [terms and safety notes](Terms.md) before enabling live access or removing cookies.

## Follow a change in advertising choices

1. Select the profile you used for [Your Online Choices](https://www.youronlinechoices.com/uk/your-ad-choices). For live monitoring, match the six characters in the extension tooltip to a Live row in **Browser coverage**.
2. Select **Privacy choice**. Open a relevant record and choose **Watch changes**. Watch advertising identifiers of interest as well. The first inventory is a baseline.
3. Set your choices on the service. Check **Recent activity** for changes and revisit the service to confirm its result. Check **Due in 7 days** before a preference expires.
4. Look for the amber dot in the sidebar. **Review** shows watched changes, disappearing preference records and returns across profiles. Reviewing clears the displayed notices only. **Returned** means an identity that was absent was seen again.

[Your Online Choices explains how preferences work](https://www.youronlinechoices.com/uk/faqs). Clearing site data, changing browsers or expiry can remove a preference. An opt-out can itself be a cookie. Removing it can reset the choice. Advertising cookies may also be used for measurement. A return does not establish that personalisation resumed. Watchtower does not read consent values, submit choices or block traffic.

## Remove a cookie

Select a record and click **Remove cookie**. No add-on, address or setup file is required to remove saved cookies.

- **Saved** — Save your work and quit the browser normally if asked. Leave the dialog open. Watchtower checks for background processes and enables **Remove saved cookie** when the browser closes. Select it and confirm the site, name, context and profile. Wait for verification before reopening the browser. Closing the dialog cancels the wait. Watchtower never quits your browser or deletes anything on a timer.
- **Live** — Confirm removal through the connected browser. If the browser cannot verify an exact match and a saved counterpart exists, choose **Remove after closing browser**. If the add-on disconnects, refresh the saved profile. Session-only records may disappear at browser exit.
- **Combined** — If one Firefox live source and one saved source have substantial overlap, matching records appear once. The label beside the name shows which method is available. The profile code identifies the live browser. Confirm it before deleting. The combined view estimates the relationship from matching metadata and cannot prove the profiles are identical.

Deleting a cookie may sign you out, empty a basket or reset an opt-out. It cannot be undone. Sites can create another cookie. Removing one record does not block future cookies or clear other site storage.

## Select several cookies

Choose **Rows** for 10 (the default), 20, 50, 100 or 200 cookies per page. Larger pages scroll inside the list. In **By site**, open a site first. Hover over a cookie or use Tab to reveal its checkbox on the left. Use Space or click to select it. The boxes stay visible until the selection is cleared.

- **Select all** includes just the current filtered page, including rows below the scroll area. The inventory stays still while you select. Background monitoring continues.
- **Cancel** clears the selection and refreshes the list. Changing page, profile, page size or filter clears it too.
- **Remove selected** opens a review grouped by browser profile and source. Check the list carefully, especially possible consent or opt-out cookies. Confirm each group separately. Handle Live groups before closing the browser for Saved groups. Review the result before proceeding. If records changed, cancel, refresh and select again.

To leave **Watching**, click **Cookie monitor** in the top bar, the Back arrow, or your mouse Back button. You can also press **Alt + Left**.

## Why a browser can appear without a count

Watchtower can discover a profile file even when it cannot read the records. Select the affected row in **Browser coverage** to see the reason above the inventory. An unavailable count is unknown.

- **File locked** means Windows reports a sharing conflict. **Database busy** means another operation is using the database. Save work, exit the browser normally and choose **Check now**. Background processes may keep files open.
- **No cookie table** means the file lacks the expected cookie table. Try another profile for that browser. Older files can remain after a browser update.
- **Access denied** or **Unsupported format** means you may need the browser’s own controls. Keep security settings enabled. **Disconnected** applies to the optional live add-on. Reconnect it or use the saved profile.

## Why records can differ

Live records come from a browser extension and can include session-only records. Saved records come from the local profile and can include expired or partitioned entries, records outside extension permissions and changes awaiting a browser refresh. Firefox can keep separate cookies for the same name and domain in different site contexts. Some profile combinations remain separate when Watchtower cannot reliably pair them.

Watchtower uses read-only metadata queries for monitoring. It checks database timestamps every five seconds and looks for installed browsers and new profiles each minute. **Check now** forces a new scan. If a profile is locked or unavailable, close the browser normally and retry. Some browsers continue in the background after you close their windows.

For a confirmed saved removal only, Watchtower performs a single-row SQLite transaction on the discovered local database. This is a direct file change outside the browser API. The selected identity, timestamps and profile must still match. Watchtower refuses detected locks, changed records, unsupported schemas, unexpected triggers and ambiguous matches. It checks the result before and after commit. No cookie values are requested or backed up. There is no recovery copy. A browser update may change its database format and prevent removal.

Discovery covers common profile locations under the current Windows account. Custom folders, private sessions, inaccessible partitions, other users and unsupported browsers can be missing. The disk scanner checks up to 128 profile directories per root and accepts up to 20,000 records per profile. Closed-browser removal supports recognised Firefox and Chromium family profiles on local drives. A failed removal does not imply the cookie is malicious.

## Optional live access

Choose **Optional live access** to connect this installation. If the Firefox add-on is already installed, select **Connect Watchtower 1.5.0**, approve the switch and toggle Watchtower Cookie Monitor off and on under **Ctrl+Shift+A → Extensions**. You can leave the old Watchtower recorder running during the switch.

For new installations, expand **First-time setup for live access**. The development add-on requires broad permissions. Firefox temporary installations end when Firefox exits. You can continue to remove saved cookies without reinstalling the add-on. To disconnect, use **Disconnect all browsers** and remove the extension from each browser.

## Interpreting impact

| Impact | Local rule |
| --- | --- |
| High | Common advertising identifiers, an invasive fingerprinting domain match, or advertising domains with more than 90 days remaining |
| Medium | Analytics, social or advertising service matches, or an unclassified cookie with long remaining life or SameSite=None |
| Low | Likely preference, consent, language, security or session functions |
| Unknown | Insufficient evidence for a useful classification |

These are Watchtower heuristics. They measure possible tracking impact. A low-impact session cookie can still be sensitive. Cookie names can be reused and a domain can serve several purposes. Site means the cookie’s scope, which may differ from the page visited. Partition information can add context. Session cookies may survive browser restoration.

**Get tracker list** requests a copy of [Disconnect’s tracking protection list](https://github.com/disconnectme/disconnect-tracking-protection) from raw.githubusercontent.com after confirmation. The unmodified list is cached locally for personal non-commercial use under [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/). Commercial use requires appropriate permission from Disconnect. No list is bundled. Refresh manually. Built-in signals work offline. Examples of vendor documentation include [Google cookie purposes](https://policies.google.com/technologies/cookies) and [Google Analytics cookies](https://developers.google.com/analytics/devguides/collection/ga4/cookie-usage).

## Data handling

The add-on receives cookie objects from the [Chromium](https://developer.chrome.com/docs/extensions/reference/api/cookies) or [Firefox](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/cookies) API. It discards values in its projection and sends only metadata and opaque identity keys to the local desktop. Watchtower does not decrypt cookies, copy browser databases or transmit browsing records to reputation providers. Cookie names and site contexts can still include identifiers.

The latest 500 changes and up to 50 review items are kept in memory for the session. Watchtower stores hashed identifiers, watch flags, presence and observation times in cookie-watch-v4.json in the local Watchtower data folder. Hashes are not encryption. The cache is limited to 60,000 records and pruned after 30 days without observation. To reset the watchlist and return history, exit Watchtower and remove only cookie-watch-v4.json. A previous cookie-watch-v3.json, cookie-watch-v2.json or cookie-watch.json is imported on first use and remains separate. To prevent re-import when resetting, also retire the old watchlist file after exiting all versions. This does not clear browser cookies.
