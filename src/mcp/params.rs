//! All `Params` structs for the rmcp tool surface, in one place.
//! Easier to scan and review the schema than scrolling through tool bodies.

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::Deserialize;

use crate::mime::{AttachmentInput, Recipient};

// ---------------------------------------------------------------------------
// Schema helpers
// ---------------------------------------------------------------------------
//
// schemars 1.x renders `serde_json::Value` as the boolean literal `true`
// (JSON Schema 2020-12 lets a boolean stand in for any-schema). Some MCP
// clients — notably Claude Code 2.1.x, which validates `inputSchema` with
// Zod — reject boolean schemas with "Invalid input" and silently DROP the
// entire tool list. We override these fields with concrete `{type: ...}`
// schemas so the validator is happy. The runtime accepts any JSON because
// `serde_json::Value` parses anything.

fn schema_any_object(_: &mut SchemaGenerator) -> Schema {
    schemars::json_schema!({ "type": "object" })
}

fn schema_optional_any_object(_: &mut SchemaGenerator) -> Schema {
    schemars::json_schema!({ "type": ["object", "null"] })
}

fn schema_any_array(_: &mut SchemaGenerator) -> Schema {
    schemars::json_schema!({ "type": "array" })
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailSearchThreadsParams {
    /// Gmail search query, e.g. `from:someone@example.com is:unread`.
    /// See <https://support.google.com/mail/answer/7190>.
    pub q: String,
    /// Page size (default 100, max 500).
    #[serde(default)]
    pub max_results: Option<u32>,
    /// Pagination cursor from a previous call.
    #[serde(default)]
    pub page_token: Option<String>,
    /// Restrict to threads with all of these label IDs.
    #[serde(default)]
    pub label_ids: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailGetThreadParams {
    pub id: String,
    /// `text` (decoded body as plain text, headers, labels and attachment list), `minimal`,
    /// `metadata`, `full` (default; Gmail's payload, body parts base64url-encoded), or `raw`.
    #[serde(default)]
    pub format: Option<String>,
    /// With `format=text`: longest body returned per message, in characters (default
    /// 20000). Longer bodies come back cut, with `truncated: true` and the full `bodyChars`.
    #[serde(default)]
    pub max_body_chars: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailGetMessageParams {
    pub id: String,
    /// `text` (decoded body as plain text, headers, labels and attachment list), `minimal`,
    /// `metadata`, `full` (default; Gmail's payload, body parts base64url-encoded), or `raw`.
    #[serde(default)]
    pub format: Option<String>,
    /// With `format=text`: longest body returned per message, in characters (default
    /// 20000). Longer bodies come back cut, with `truncated: true` and the full `bodyChars`.
    #[serde(default)]
    pub max_body_chars: Option<u32>,
    /// When `format=metadata`, restricts the headers returned.
    #[serde(default)]
    pub metadata_headers: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailListMessagesParams {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub max_results: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
    #[serde(default)]
    pub label_ids: Vec<String>,
    #[serde(default)]
    pub include_spam_trash: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailListAttachmentsParams {
    pub message_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailDownloadAttachmentParams {
    pub message_id: String,
    pub attachment_id: String,
    /// Preferred: write the decoded bytes to this path inside the server's
    /// `FILE_ROOT` exchange directory and return `{ path, sizeBytes, filename,
    /// mimeType }` instead of base64. Exclusive with `to_drive_folder_id`.
    #[serde(default)]
    pub dest_path: Option<String>,
    /// Alternative: push the attachment straight into Google Drive. Set to a
    /// Drive folder ID, or `"root"` for My Drive. Exclusive with `dest_path`.
    #[serde(default)]
    pub to_drive_folder_id: Option<String>,
    /// Optional filename override (used for `dest_path`'s Drive upload name /
    /// returned metadata). Inferred from the message when omitted.
    #[serde(default)]
    pub filename: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailGetThreadUrlParams {
    pub thread_id: String,
    /// Optional Gmail account index (the `u/{idx}` path segment). If omitted,
    /// the URL uses the connected account's email so it routes correctly when
    /// the user is signed into multiple Google accounts in the browser.
    #[serde(default)]
    pub account_index: Option<u8>,
}

// ---------------------------------------------------------------------------
// Send / Draft
// ---------------------------------------------------------------------------

/// Common payload shared between `gmail_send` and the draft tools.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailComposeParams {
    /// Recipients in the To: header. At least one of `to`, `cc`, `bcc` required.
    #[serde(default)]
    pub to: Vec<Recipient>,
    #[serde(default)]
    pub cc: Vec<Recipient>,
    #[serde(default)]
    pub bcc: Vec<Recipient>,
    /// Subject line. Ignored if `reply_to_message_id` is set and this is empty
    /// (the original subject with a single `Re: ` prefix is used instead).
    #[serde(default)]
    pub subject: String,
    /// Plain-text body. At least one of `body_text` / `body_html` required.
    #[serde(default)]
    pub body_text: Option<String>,
    /// HTML body. When both are present, a `multipart/alternative` is sent.
    #[serde(default)]
    pub body_html: Option<String>,
    /// Attachments — base64-encoded data inline OR an absolute server-side
    /// path. 24 MB cap, total.
    #[serde(default)]
    pub attachments: Vec<AttachmentInput>,
    /// Gmail message ID of the message being replied to. When set, this tool
    /// fetches that message's `Message-Id`/`References`/`Subject`/`threadId`
    /// and builds a properly-threaded reply (In-Reply-To + References headers,
    /// `Re:` subject prefix, threadId on the API request).
    #[serde(default)]
    pub reply_to_message_id: Option<String>,
    /// Explicit Gmail thread ID. Usually inferred from `reply_to_message_id`.
    /// Only set this if you know what you're doing.
    #[serde(default)]
    pub thread_id: Option<String>,
    /// Append the sender's Gmail signature (from Gmail settings, the sendAs entry matching the From address). HTML part gets it in a `gmail_signature` div; a text-only body is turned into HTML so the draft is multipart. Default false.
    #[serde(default)]
    pub append_signature: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailSendParams {
    #[serde(flatten)]
    pub compose: GmailComposeParams,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailCreateDraftParams {
    #[serde(flatten)]
    pub compose: GmailComposeParams,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailGetDraftParams {
    pub id: String,
    #[serde(default)]
    pub format: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailListDraftsParams {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub max_results: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailUpdateDraftParams {
    pub id: String,
    #[serde(flatten)]
    pub compose: GmailComposeParams,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailDeleteDraftParams {
    pub id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailSendDraftParams {
    pub id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailGetSignatureParams {
    /// Send-as address to read. Default: the default send-as address.
    #[serde(default)]
    pub send_as_email: Option<String>,
}

// ---------------------------------------------------------------------------
// Labels
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailGetLabelParams {
    pub id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailCreateLabelParams {
    pub name: String,
    /// `labelShow` (default), `labelHide`, or `labelShowIfUnread`.
    #[serde(default)]
    pub label_list_visibility: Option<String>,
    /// `show` (default) or `hide`.
    #[serde(default)]
    pub message_list_visibility: Option<String>,
    #[serde(default)]
    pub color: Option<crate::google::gmail::LabelColor>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailUpdateLabelParams {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub label_list_visibility: Option<String>,
    #[serde(default)]
    pub message_list_visibility: Option<String>,
    #[serde(default)]
    pub color: Option<crate::google::gmail::LabelColor>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailDeleteLabelParams {
    pub id: String,
}

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GmailFilterCriteria {
    /// Sender to match: an address, a domain, or any Gmail `from:` term.
    #[serde(default)]
    pub from: Option<String>,
    /// Recipient to match (To, Cc and Bcc).
    #[serde(default)]
    pub to: Option<String>,
    /// Case-insensitive phrase in the subject.
    #[serde(default)]
    pub subject: Option<String>,
    /// Gmail search query the message must match, same syntax as the search
    /// box, e.g. `list:news.example.com` or `has:attachment larger:5M`.
    #[serde(default)]
    pub query: Option<String>,
    /// Gmail search query the message must NOT match.
    #[serde(default)]
    pub negated_query: Option<String>,
    /// `true` matches only messages with an attachment.
    #[serde(default)]
    pub has_attachment: Option<bool>,
    /// `true` never matches chat messages.
    #[serde(default)]
    pub exclude_chats: Option<bool>,
    /// Size threshold in bytes. Requires `size_comparison`.
    #[serde(default)]
    pub size: Option<u32>,
    /// `larger` or `smaller`. Requires `size`.
    #[serde(default)]
    pub size_comparison: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GmailFilterAction {
    /// Label IDs to add. User labels by ID from `gmail_list_labels`; system
    /// IDs: `STARRED`, `IMPORTANT`, `TRASH` (delete).
    #[serde(default)]
    pub add_label_ids: Vec<String>,
    /// Label IDs to remove: `INBOX` skips the inbox (archive), `UNREAD` marks
    /// read, `IMPORTANT` never marks important, `SPAM` never sends to spam.
    #[serde(default)]
    pub remove_label_ids: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GmailCreateFilterParams {
    /// Which incoming messages match. At least one field required.
    pub criteria: GmailFilterCriteria,
    /// What happens to matching messages. At least one label change
    /// required. Forwarding is not supported.
    pub action: GmailFilterAction,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailDeleteFilterParams {
    /// Filter ID from `gmail_list_filters`.
    pub id: String,
}

// ---------------------------------------------------------------------------
// Organize
// ---------------------------------------------------------------------------

/// What kind of object a label-modifying tool should target.
#[derive(Debug, Deserialize, JsonSchema, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum LabelTarget {
    Message,
    Thread,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailModifyLabelsParams {
    pub target: LabelTarget,
    /// ID of the message OR thread to modify (matches `target`).
    pub id: String,
    #[serde(default)]
    pub add_label_ids: Vec<String>,
    #[serde(default)]
    pub remove_label_ids: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailLabelChangeParams {
    pub target: LabelTarget,
    /// IDs to apply the change to. Each ID is mutated independently;
    /// the tool returns an array of results.
    pub ids: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GmailTrashParams {
    pub target: LabelTarget,
    pub ids: Vec<String>,
}

// ===========================================================================
// Files (file-exchange directory maintenance) — only present when FILE_ROOT
// is enabled.
// ===========================================================================

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FilesInfoParams {
    /// Cap on the number of files listed (newest-first by default is not
    /// applied; entries are returned oldest-first so stale files surface).
    /// Default 100.
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FilesCleanupParams {
    /// Only select files older than this many hours (by modified time).
    /// Omit to select regardless of age.
    #[serde(default)]
    pub older_than_hours: Option<f64>,
    /// Only select files whose name contains this substring (case-insensitive).
    /// Omit to select regardless of name.
    #[serde(default)]
    pub name_contains: Option<String>,
    /// SAFETY: defaults to `true` — a dry run that only REPORTS what would be
    /// deleted and removes nothing. Pass `false` to actually delete. Files in
    /// the reserved `keep/` subdirectory are never deleted.
    #[serde(default = "default_true")]
    pub dry_run: bool,
}

// ===========================================================================
// Sheets
// ===========================================================================

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SheetsCreateParams {
    pub title: String,
    /// Optional initial sheet titles (each becomes a tab).
    #[serde(default)]
    pub sheet_titles: Vec<String>,
    /// Optional locale (e.g. `en_US`).
    #[serde(default)]
    pub locale: Option<String>,
    /// Optional time zone (e.g. `America/New_York`).
    #[serde(default)]
    pub time_zone: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SheetsGetParams {
    pub spreadsheet_id: String,
    /// Restrict to specific A1 ranges (otherwise the whole spreadsheet).
    #[serde(default)]
    pub ranges: Vec<String>,
    /// Include the actual cell data (heavy). Default false.
    #[serde(default)]
    pub include_grid_data: bool,
    /// Field mask (e.g. `properties.title,sheets.properties`). Default returns the full resource.
    #[serde(default)]
    pub fields: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SheetsGetValuesParams {
    pub spreadsheet_id: String,
    /// A1 range, e.g. `Sheet1!A1:C10` or `Sheet1` for a whole tab.
    pub range: String,
    /// `ROWS` (default) or `COLUMNS`.
    #[serde(default)]
    pub major_dimension: Option<String>,
    /// `FORMATTED_VALUE` (default), `UNFORMATTED_VALUE`, or `FORMULA`.
    #[serde(default)]
    pub value_render_option: Option<String>,
    /// `SERIAL_NUMBER` (default) or `FORMATTED_STRING`.
    #[serde(default)]
    pub date_time_render_option: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SheetsBatchGetValuesParams {
    pub spreadsheet_id: String,
    pub ranges: Vec<String>,
    #[serde(default)]
    pub major_dimension: Option<String>,
    #[serde(default)]
    pub value_render_option: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SheetsUpdateValuesParams {
    pub spreadsheet_id: String,
    pub range: String,
    /// 2-D array, e.g. `[["A1","B1"],["A2","B2"]]`.
    #[schemars(schema_with = "schema_any_array")]
    pub values: serde_json::Value,
    /// `RAW` (default — values stored as-is) or `USER_ENTERED` (parses
    /// formulas, dates, percentages like the UI does).
    #[serde(default)]
    pub value_input_option: Option<String>,
    #[serde(default)]
    pub major_dimension: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SheetsAppendValuesParams {
    pub spreadsheet_id: String,
    /// A1 range that defines the table to append to (e.g. `Sheet1!A:Z`).
    pub range: String,
    #[schemars(schema_with = "schema_any_array")]
    pub values: serde_json::Value,
    /// `RAW` (default) or `USER_ENTERED`.
    #[serde(default)]
    pub value_input_option: Option<String>,
    /// `OVERWRITE` (default — replace existing rows) or `INSERT_ROWS` (push them down).
    #[serde(default)]
    pub insert_data_option: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SheetsClearValuesParams {
    pub spreadsheet_id: String,
    pub range: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SheetsBatchUpdateValuesParams {
    pub spreadsheet_id: String,
    /// Body for the values:batchUpdate API. Pass the full body, e.g.
    /// `{"valueInputOption":"USER_ENTERED","data":[{"range":"...","values":[[...]]}]}`.
    #[schemars(schema_with = "schema_any_object")]
    pub body: serde_json::Value,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SheetsBatchUpdateParams {
    pub spreadsheet_id: String,
    /// Full body for spreadsheets:batchUpdate, e.g.
    /// `{"requests":[{"addSheet":{"properties":{"title":"X"}}}],"includeSpreadsheetInResponse":true}`.
    /// See <https://developers.google.com/sheets/api/reference/rest/v4/spreadsheets/request>
    #[schemars(schema_with = "schema_any_object")]
    pub body: serde_json::Value,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SheetsAddSheetParams {
    pub spreadsheet_id: String,
    pub title: String,
    /// Optional grid size; defaults to Google's defaults.
    #[serde(default)]
    pub row_count: Option<u32>,
    #[serde(default)]
    pub column_count: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SheetsDeleteSheetParams {
    pub spreadsheet_id: String,
    /// Numeric sheetId of the tab to delete (NOT its title).
    pub sheet_id: i64,
}

// ===========================================================================
// Drive
// ===========================================================================

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveListFilesParams {
    /// Drive query (<https://developers.google.com/drive/api/guides/search-files>),
    /// e.g. `name contains 'invoice' and mimeType = 'application/pdf'`.
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
    /// Field mask. Default returns id,name,mimeType,parents,modifiedTime,size,webViewLink.
    #[serde(default)]
    pub fields: Option<String>,
    /// e.g. `modifiedTime desc`, `name`, `createdTime desc`.
    #[serde(default)]
    pub order_by: Option<String>,
    /// `drive`, `appDataFolder`, or `photos`. Default `drive`.
    #[serde(default)]
    pub spaces: Option<String>,
    /// Set true to include items from Shared Drives (and to send the
    /// supportsAllDrives flag automatically).
    #[serde(default)]
    pub include_items_from_all_drives: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveGetFileParams {
    pub file_id: String,
    #[serde(default)]
    pub fields: Option<String>,
    #[serde(default)]
    pub supports_all_drives: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveCreateFolderParams {
    pub name: String,
    /// Parent folder ID. Omit for root.
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveCreateFileParams {
    pub name: String,
    /// MIME type for the upload (e.g. `text/plain`, `application/pdf`).
    /// Inferred from `name`/`path` when omitted.
    #[serde(default)]
    pub mime_type: Option<String>,
    /// File content as base64. Fallback transport — prefer `path` locally.
    /// Exactly one of `data_base64` / `path` is required.
    #[serde(default)]
    pub data_base64: Option<String>,
    /// Preferred: read the content from this path inside the server's
    /// `FILE_ROOT` exchange directory. No base64 through the model's context.
    #[serde(default)]
    pub path: Option<String>,
    /// Optional Drive folder to nest the file under.
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveUpdateMetadataParams {
    pub file_id: String,
    /// Optional rename.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// Comma-separated list of parent IDs to add (e.g. for moving into a folder).
    #[serde(default)]
    pub add_parents: Option<String>,
    /// Comma-separated list of parent IDs to remove.
    #[serde(default)]
    pub remove_parents: Option<String>,
    /// Star/unstar.
    #[serde(default)]
    pub starred: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveUpdateContentParams {
    pub file_id: String,
    /// New content MIME type. Inferred from `path` when omitted.
    #[serde(default)]
    pub mime_type: Option<String>,
    /// New content as base64. Exactly one of `data_base64` / `path` required.
    #[serde(default)]
    pub data_base64: Option<String>,
    /// Preferred: read new content from this path inside `FILE_ROOT`.
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveDownloadFileParams {
    pub file_id: String,
    /// Preferred: write the bytes to this path inside the server's `FILE_ROOT`
    /// exchange directory and return `{ path, sizeBytes, contentType }`
    /// instead of base64. Nothing enters the model's context.
    #[serde(default)]
    pub dest_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveExportFileParams {
    pub file_id: String,
    /// Target MIME type, e.g. `application/pdf`,
    /// `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`,
    /// `text/csv`, `text/markdown`.
    pub export_mime_type: String,
    /// Preferred: write the exported bytes to this path inside `FILE_ROOT` and
    /// return `{ path, sizeBytes, contentType }` instead of base64.
    #[serde(default)]
    pub dest_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveCopyFileParams {
    pub file_id: String,
    /// Optional new name; defaults to `Copy of <original>`.
    #[serde(default)]
    pub name: Option<String>,
    /// Parent folder for the copy.
    #[serde(default)]
    pub parent_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveTrashFileParams {
    pub file_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveDeletePermanentParams {
    pub file_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveSharePermissionParams {
    pub file_id: String,
    /// `reader`, `commenter`, `writer`, `fileOrganizer`, `organizer`, or `owner`.
    pub role: String,
    /// `user`, `group`, `domain`, or `anyone`.
    pub r#type: String,
    /// Required when `type=user` or `type=group`.
    #[serde(default)]
    pub email_address: Option<String>,
    /// Required when `type=domain`.
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default = "default_send_notification")]
    pub send_notification_email: bool,
    #[serde(default)]
    pub email_message: Option<String>,
}

fn default_send_notification() -> bool {
    true
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveListPermissionsParams {
    pub file_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DriveDeletePermissionParams {
    pub file_id: String,
    pub permission_id: String,
}

// ===========================================================================
// Docs
// ===========================================================================

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsCreateParams {
    pub title: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsGetParams {
    pub document_id: String,
    /// `DEFAULT_FOR_CURRENT_ACCESS` (default), `SUGGESTIONS_INLINE`,
    /// `PREVIEW_SUGGESTIONS_ACCEPTED`, `PREVIEW_WITHOUT_SUGGESTIONS`.
    #[serde(default)]
    pub suggestions_view_mode: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsGetTextParams {
    pub document_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsAppendTextParams {
    pub document_id: String,
    pub text: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsInsertTextParams {
    pub document_id: String,
    pub text: String,
    /// Character index where to insert (0 = before everything; 1 = after
    /// the document's leading section break which is the typical
    /// "start of body" position).
    pub index: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsReplaceTextParams {
    pub document_id: String,
    pub find: String,
    pub replace: String,
    /// Default false — case-insensitive search.
    #[serde(default)]
    pub match_case: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsBatchUpdateParams {
    pub document_id: String,
    /// Full body for documents:batchUpdate, e.g.
    /// `{"requests":[{"insertText":{"location":{"index":1},"text":"..."}}]}`.
    /// See <https://developers.google.com/docs/api/reference/rest/v1/documents/request>
    #[schemars(schema_with = "schema_any_object")]
    pub body: serde_json::Value,
}

/// A character index range. End is exclusive (Docs convention).
/// All indexes count UTF-16 code units (matches what `docs_get` returns).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct DocsRange {
    pub start_index: u32,
    pub end_index: u32,
}

/// Subset of Docs `TextStyle` exposed to agents. Pass only the fields you
/// want to set; omitted fields are left untouched.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct DocsTextStyleSpec {
    #[serde(default)]
    pub bold: Option<bool>,
    #[serde(default)]
    pub italic: Option<bool>,
    #[serde(default)]
    pub underline: Option<bool>,
    #[serde(default)]
    pub strikethrough: Option<bool>,
    /// Font size in points (e.g. 14).
    #[serde(default)]
    pub font_size_pt: Option<f64>,
    /// Font family name (e.g. "Roboto", "Roboto Mono", "Arial").
    #[serde(default)]
    pub font_family: Option<String>,
    /// Foreground (text) color as `#rrggbb` hex.
    #[serde(default)]
    pub foreground_color_hex: Option<String>,
    /// Background (highlight) color as `#rrggbb` hex.
    #[serde(default)]
    pub background_color_hex: Option<String>,
    /// Hyperlink URL. Pass an empty string to remove an existing link.
    #[serde(default)]
    pub link_url: Option<String>,
    /// `SUBSCRIPT`, `SUPERSCRIPT`, or `NONE`.
    #[serde(default)]
    pub baseline_offset: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsInsertStyledParams {
    pub document_id: String,
    pub text: String,
    /// Where to insert. Omit to append at the end of the body.
    #[serde(default)]
    pub at_index: Option<u32>,
    /// Optional text styling applied to ALL inserted text. Use
    /// `docs_format_text` to style a substring after the fact.
    #[serde(default)]
    pub text_style: Option<DocsTextStyleSpec>,
    /// Optional named paragraph style: `NORMAL_TEXT` (default), `TITLE`,
    /// `SUBTITLE`, `HEADING_1`, `HEADING_2`, `HEADING_3`, `HEADING_4`,
    /// `HEADING_5`, `HEADING_6`. Applied to the paragraph(s) containing
    /// the inserted text.
    #[serde(default)]
    pub paragraph_style: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsFormatTextParams {
    pub document_id: String,
    /// Style this exact range. Mutually exclusive with `match`.
    #[serde(default)]
    pub range: Option<DocsRange>,
    /// Find every occurrence of this string and style each match.
    /// Mutually exclusive with `range`. Matches that span multiple
    /// `textRun` boundaries (e.g. across a bold↔normal style edge) are
    /// not detected — split your search if necessary.
    #[serde(default, rename = "match")]
    pub match_text: Option<String>,
    /// Default false (case-insensitive) when matching by text.
    #[serde(default)]
    pub match_case: bool,
    /// Text styling to apply.
    #[serde(default)]
    pub text_style: Option<DocsTextStyleSpec>,
    /// Optional paragraph styling (named style type).
    #[serde(default)]
    pub paragraph_style: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsMakeListParams {
    pub document_id: String,
    /// Range covering the paragraphs to listify.
    pub range: DocsRange,
    /// Convenience: `bullet` (default) or `numbered`. Ignored when
    /// `bullet_preset` is provided.
    #[serde(default)]
    pub style: Option<String>,
    /// Override the preset directly. Common values:
    /// `BULLET_DISC_CIRCLE_SQUARE`, `BULLET_ARROW_DIAMOND_DISC`,
    /// `BULLET_CHECKBOX`, `NUMBERED_DECIMAL_ALPHA_ROMAN`,
    /// `NUMBERED_DECIMAL_NESTED`. See
    /// <https://developers.google.com/docs/api/reference/rest/v1/documents/request#bulletglyphpreset>
    #[serde(default)]
    pub bullet_preset: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsInsertTableParams {
    pub document_id: String,
    pub rows: u32,
    pub columns: u32,
    /// Where to insert. Omit to append at the end of the body.
    #[serde(default)]
    pub at_index: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DocsInsertImageParams {
    pub document_id: String,
    /// Public HTTPS URL for the image (PNG, JPEG, or GIF; up to 50 MB
    /// and 25 megapixels). Drive image URLs work if the file is shared
    /// publicly.
    pub image_url: String,
    /// Optional explicit width in points (e.g. 200). If omitted, Docs
    /// uses the image's natural size.
    #[serde(default)]
    pub width_pt: Option<f64>,
    /// Optional explicit height in points.
    #[serde(default)]
    pub height_pt: Option<f64>,
    /// Where to insert. Omit to append at the end of the body.
    #[serde(default)]
    pub at_index: Option<u32>,
}

// ===========================================================================
// Calendar
// ===========================================================================

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarListCalendarsParams {
    /// Page size (Google default 100, max 250).
    #[serde(default)]
    pub max_results: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
    /// Include calendars the user has hidden from their list. Default false.
    #[serde(default)]
    pub show_hidden: bool,
    /// Include calendars marked deleted. Default false.
    #[serde(default)]
    pub show_deleted: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarGetCalendarParams {
    /// Calendar ID — `"primary"` for the user's main calendar, an email
    /// address for a person/group calendar, or a `…@group.calendar.google.com`
    /// ID for a secondary calendar.
    pub calendar_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarCreateCalendarParams {
    pub summary: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    /// IANA time zone (e.g. `America/New_York`). Defaults to the user's.
    #[serde(default)]
    pub time_zone: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarDeleteCalendarParams {
    /// Calendar ID. The user's primary calendar cannot be deleted —
    /// Google rejects with 403/400.
    pub calendar_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarListEventsParams {
    /// Calendar ID. Use `"primary"` for the user's main calendar. Default `primary`.
    #[serde(default = "default_primary_calendar")]
    pub calendar_id: String,
    /// Lower bound (inclusive). RFC3339 timestamp with offset, e.g. `2026-05-05T00:00:00-04:00`.
    #[serde(default)]
    pub time_min: Option<String>,
    /// Upper bound (exclusive). RFC3339 timestamp with offset.
    #[serde(default)]
    pub time_max: Option<String>,
    /// Free-text search across summary, description, location, attendees.
    #[serde(default)]
    pub q: Option<String>,
    /// Page size (Google default 250, max 2500).
    #[serde(default)]
    pub max_results: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
    /// `true` (recommended for agent reads) expands recurring events into
    /// individual instances. Default `true`.
    #[serde(default = "default_true")]
    pub single_events: bool,
    /// `startTime` (only valid with `single_events=true`) or `updated`.
    #[serde(default)]
    pub order_by: Option<String>,
    /// Include cancelled events. Default false.
    #[serde(default)]
    pub show_deleted: bool,
    /// IANA time zone applied to returned `dateTime` strings. Defaults to calendar's.
    #[serde(default)]
    pub time_zone: Option<String>,
    /// Lower bound (inclusive) on event modification time, RFC3339.
    #[serde(default)]
    pub updated_min: Option<String>,
}

fn default_primary_calendar() -> String {
    "primary".into()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarGetEventParams {
    #[serde(default = "default_primary_calendar")]
    pub calendar_id: String,
    pub event_id: String,
    /// Time zone for returned `dateTime` strings.
    #[serde(default)]
    pub time_zone: Option<String>,
}

/// One attendee on an event.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct CalendarAttendeeInput {
    pub email: String,
    #[serde(default)]
    pub display_name: Option<String>,
    /// Mark as optional attendee. Default false.
    #[serde(default)]
    pub optional: bool,
    /// `needsAction` (default), `accepted`, `declined`, `tentative`.
    #[serde(default)]
    pub response_status: Option<String>,
}

/// Common event payload shared by create + patch tools. All fields are
/// optional on patch; create requires at least `summary` plus a start/end pair.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct CalendarEventFields {
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    /// All-day start date (YYYY-MM-DD). Mutually exclusive with `start_date_time`.
    #[serde(default)]
    pub start_date: Option<String>,
    /// All-day end date (YYYY-MM-DD, exclusive). Mutually exclusive with `end_date_time`.
    #[serde(default)]
    pub end_date: Option<String>,
    /// Timed start (RFC3339 with offset, e.g. `2026-05-05T13:00:00-04:00`).
    /// Mutually exclusive with `start_date`.
    #[serde(default)]
    pub start_date_time: Option<String>,
    /// Timed end (RFC3339 with offset). Mutually exclusive with `end_date`.
    #[serde(default)]
    pub end_date_time: Option<String>,
    /// IANA time zone applied to `start_date_time` / `end_date_time` if they
    /// are provided without an explicit offset (and required for recurring
    /// timed events).
    #[serde(default)]
    pub time_zone: Option<String>,
    /// Attendees. Setting on a patch REPLACES the existing list — to add or
    /// remove individuals you need to read first, mutate, then send.
    #[serde(default)]
    pub attendees: Option<Vec<CalendarAttendeeInput>>,
    /// RRULE/EXRULE/RDATE/EXDATE strings, e.g. `["RRULE:FREQ=WEEKLY;BYDAY=MO"]`.
    #[serde(default)]
    pub recurrence: Option<Vec<String>>,
    /// Override default reminders with one or more popup reminders, expressed
    /// as minutes before the event. Pass an empty list to silence reminders.
    #[serde(default)]
    pub reminders_minutes_before: Option<Vec<u32>>,
    /// `default`, `public`, `private`, or `confidential`.
    #[serde(default)]
    pub visibility: Option<String>,
    /// `opaque` (busy, default) or `transparent` (free).
    #[serde(default)]
    pub transparency: Option<String>,
    /// Numeric color ID from `calendar_list_colors` (`event` palette).
    #[serde(default)]
    pub color_id: Option<String>,
    /// Add a Google Meet conference. Sets `conferenceData.createRequest`.
    /// Server passes `conferenceDataVersion=1` automatically.
    #[serde(default)]
    pub add_conference: bool,
    /// Free-form merge: any extra Event resource fields (e.g. `attachments`,
    /// `extendedProperties`, `guestsCanModify`). Merged on top of the
    /// structured fields above. See
    /// <https://developers.google.com/calendar/api/v3/reference/events>.
    #[serde(default)]
    #[schemars(schema_with = "schema_optional_any_object")]
    pub extra_event_fields: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarCreateEventParams {
    #[serde(default = "default_primary_calendar")]
    pub calendar_id: String,
    #[serde(flatten)]
    pub event: CalendarEventFields,
    /// `all`, `externalOnly`, or `none` (default — agent should not spam
    /// guests by default).
    #[serde(default)]
    pub send_updates: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarQuickAddEventParams {
    #[serde(default = "default_primary_calendar")]
    pub calendar_id: String,
    /// Natural-language event description, e.g.
    /// `Lunch with Sara tomorrow at 1pm` or
    /// `Dentist 2026-06-12 14:00`. Google's parser is timezone-aware on
    /// the calendar's time zone.
    pub text: String,
    #[serde(default)]
    pub send_updates: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarPatchEventParams {
    #[serde(default = "default_primary_calendar")]
    pub calendar_id: String,
    pub event_id: String,
    #[serde(flatten)]
    pub event: CalendarEventFields,
    #[serde(default)]
    pub send_updates: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarDeleteEventParams {
    #[serde(default = "default_primary_calendar")]
    pub calendar_id: String,
    pub event_id: String,
    #[serde(default)]
    pub send_updates: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarMoveEventParams {
    #[serde(default = "default_primary_calendar")]
    pub calendar_id: String,
    pub event_id: String,
    /// Target calendar ID.
    pub destination_calendar_id: String,
    #[serde(default)]
    pub send_updates: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarRespondToEventParams {
    #[serde(default = "default_primary_calendar")]
    pub calendar_id: String,
    pub event_id: String,
    /// Email address of the attendee whose response to set. Defaults to the
    /// authenticated user's email (looked up via `gmail_get_profile` /
    /// session). Provide explicitly if responding on behalf of another
    /// attendee.
    #[serde(default)]
    pub attendee_email: Option<String>,
    /// `accepted`, `declined`, or `tentative`.
    pub response_status: String,
    /// Optional comment (free text shown to other attendees).
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub send_updates: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CalendarFreebusyParams {
    /// RFC3339 lower bound.
    pub time_min: String,
    /// RFC3339 upper bound.
    pub time_max: String,
    /// Calendar IDs to query. Default: `["primary"]`.
    #[serde(default)]
    pub calendar_ids: Vec<String>,
    /// IANA time zone for the returned busy intervals. Defaults to UTC.
    #[serde(default)]
    pub time_zone: Option<String>,
}

// ===========================================================================
// Tasks
// ===========================================================================

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksListTasklistsParams {
    /// Page size (max 100).
    #[serde(default)]
    pub max_results: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksTasklistIdParams {
    /// Task list ID, or `@default` for the user's default list.
    pub tasklist_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksCreateTasklistParams {
    pub title: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksUpdateTasklistParams {
    pub tasklist_id: String,
    /// New title for the list.
    pub title: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksListParams {
    /// Task list ID, or `@default` for the user's default list.
    #[serde(default = "default_tasklist")]
    pub tasklist_id: String,
    /// Include completed tasks. Default true.
    #[serde(default = "default_true")]
    pub show_completed: bool,
    /// Include hidden (completed and cleared from the UI) tasks. Default false.
    #[serde(default)]
    pub show_hidden: bool,
    /// Include deleted tasks. Default false.
    #[serde(default)]
    pub show_deleted: bool,
    /// RFC3339 lower bound on `due`.
    #[serde(default)]
    pub due_min: Option<String>,
    /// RFC3339 upper bound on `due`.
    #[serde(default)]
    pub due_max: Option<String>,
    #[serde(default)]
    pub completed_min: Option<String>,
    #[serde(default)]
    pub completed_max: Option<String>,
    #[serde(default)]
    pub updated_min: Option<String>,
    /// Page size (max 100).
    #[serde(default)]
    pub max_results: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksTaskIdParams {
    #[serde(default = "default_tasklist")]
    pub tasklist_id: String,
    pub task_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksCreateParams {
    /// Task list ID, or `@default` for the user's default list.
    #[serde(default = "default_tasklist")]
    pub tasklist_id: String,
    pub title: String,
    /// Free-text notes (max 8192 characters).
    #[serde(default)]
    pub notes: Option<String>,
    /// Due date as RFC3339. Google Tasks stores the DATE only — the time
    /// component is accepted and then discarded.
    #[serde(default)]
    pub due: Option<String>,
    /// Create as a subtask of this task ID.
    #[serde(default)]
    pub parent: Option<String>,
    /// Insert directly after this sibling task ID (omit for top of the list).
    #[serde(default)]
    pub previous: Option<String>,
    /// Mark it already done on creation.
    #[serde(default)]
    pub completed: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksUpdateParams {
    #[serde(default = "default_tasklist")]
    pub tasklist_id: String,
    pub task_id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    /// RFC3339 due date. Pass `""` to clear it.
    #[serde(default)]
    pub due: Option<String>,
    /// `needsAction` or `completed`.
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksCompleteParams {
    #[serde(default = "default_tasklist")]
    pub tasklist_id: String,
    pub task_id: String,
    /// Set false to reopen a completed task.
    #[serde(default = "default_true")]
    pub completed: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TasksMoveParams {
    #[serde(default = "default_tasklist")]
    pub tasklist_id: String,
    pub task_id: String,
    /// New parent task ID (makes it a subtask). Omit to keep it top-level.
    #[serde(default)]
    pub parent: Option<String>,
    /// Place directly after this sibling task ID. Omit to move to the top.
    #[serde(default)]
    pub previous: Option<String>,
    /// Move to a different task list.
    #[serde(default)]
    pub destination_tasklist: Option<String>,
}

fn default_tasklist() -> String {
    "@default".to_string()
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

/// Body-less params for the Health tools that take no input.
#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct HealthNoParams {}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HealthPairedDevicesParams {
    /// Page size.
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HealthListDataPointsParams {
    /// Data type, hyphenated (for example `steps`, `heart-rate`, `sleep`).
    /// See `health_list_data_types`.
    pub data_type: String,
    /// Inclusive lower bound. Local `YYYY-MM-DD` / `YYYY-MM-DDTHH:MM:SS`
    /// (no zone) or RFC3339 with `Z` or an offset. Not with `filter`.
    #[serde(default)]
    pub start: Option<String>,
    /// Exclusive upper bound, same format and kind as `start`. Not with `filter`.
    #[serde(default)]
    pub end: Option<String>,
    /// Raw Health API filter, sent verbatim. Exclusive with `start` / `end`.
    #[serde(default)]
    pub filter: Option<String>,
    /// `all-sources`, `google-wearables`, `google-sources` or `self-sources`.
    #[serde(default)]
    pub data_source_family: Option<String>,
    /// Page size. Default 200; the API caps exercise and sleep at 25.
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
    /// Call `:reconcile` to merge sources into one de-duplicated stream.
    /// Default false.
    #[serde(default)]
    pub reconcile: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HealthGetDataPointParams {
    /// Data type, hyphenated. Must support `get`.
    pub data_type: String,
    /// Digits, or a full name `users/<me|digits>/dataTypes/<type>/dataPoints/<digits>`.
    pub id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HealthRollupParams {
    /// Data type, hyphenated. Must support `rollup`.
    pub data_type: String,
    /// Window start, RFC3339 with `Z` or an offset.
    pub start: String,
    /// Window end (exclusive), RFC3339 with `Z` or an offset.
    pub end: String,
    /// Bucket size: `90s`, `15m`, `1h`, `1d` or bare seconds like `3600`.
    pub window: String,
    #[serde(default)]
    pub data_source_family: Option<String>,
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HealthDailyRollupParams {
    /// Data type, hyphenated. Must support `dailyRollup`.
    pub data_type: String,
    /// First local day, `YYYY-MM-DD`.
    pub start_date: String,
    /// Last local day, `YYYY-MM-DD`, exclusive.
    pub end_date: String,
    /// Days per bucket. Default 1.
    #[serde(default)]
    pub window_days: Option<u32>,
    #[serde(default)]
    pub data_source_family: Option<String>,
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HealthExportTcxParams {
    /// Exercise id (digits) or full name `users/<me|digits>/dataTypes/exercise/dataPoints/<digits>`.
    pub exercise_id: String,
    /// Destination path inside `FILE_ROOT` for the TCX file.
    pub dest_path: String,
    /// Include points without GPS. Default true.
    #[serde(default = "default_true")]
    pub partial_data: bool,
}

// ---------------------------------------------------------------------------
// Chat
// ---------------------------------------------------------------------------

/// Space type shortcut for `chat_list_spaces`.
#[derive(Debug, Deserialize, JsonSchema, Clone, Copy)]
pub enum ChatSpaceType {
    #[serde(rename = "SPACE")]
    Space,
    #[serde(rename = "GROUP_CHAT")]
    GroupChat,
    #[serde(rename = "DIRECT_MESSAGE")]
    DirectMessage,
}

impl ChatSpaceType {
    /// The Chat API spelling, as used in `spaceType = "..."`.
    pub fn api_name(self) -> &'static str {
        match self {
            ChatSpaceType::Space => "SPACE",
            ChatSpaceType::GroupChat => "GROUP_CHAT",
            ChatSpaceType::DirectMessage => "DIRECT_MESSAGE",
        }
    }
}

/// How a threaded reply behaves when it cannot be placed in the thread.
#[derive(Debug, Deserialize, JsonSchema, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum ChatReplyMode {
    FallbackNewThread,
    OrFail,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatListSpacesParams {
    /// Page size, max 1000.
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
    /// Raw Chat filter, e.g. `spaceType = "SPACE"`. Exclusive with `space_type`.
    #[serde(default)]
    pub filter: Option<String>,
    /// Shortcut that builds `spaceType = "<value>"`. Exclusive with `filter`.
    #[serde(default)]
    pub space_type: Option<ChatSpaceType>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatSpaceParams {
    /// Space resource name, `spaces/<id>`.
    pub space: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatFindDirectMessageParams {
    /// Email address (`someone@example.com`) or user name (`users/<id>`).
    pub user: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatListMembersParams {
    /// Space resource name, `spaces/<id>`.
    pub space: String,
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
    /// Raw Chat filter, passed through as-is.
    #[serde(default)]
    pub filter: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatListMessagesParams {
    /// Space resource name, `spaces/<id>`.
    pub space: String,
    /// Page size, max 1000.
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
    /// Sort order, e.g. `createTime desc`.
    #[serde(default)]
    pub order_by: Option<String>,
    /// Only messages created after this RFC3339 time, e.g. `2026-01-31T12:00:00Z`.
    #[serde(default)]
    pub after: Option<String>,
    /// Only messages created before this RFC3339 time.
    #[serde(default)]
    pub before: Option<String>,
    /// Thread resource name, `spaces/<id>/threads/<id>`, to list one thread.
    #[serde(default)]
    pub thread: Option<String>,
    /// Include deleted messages. Default false.
    #[serde(default)]
    pub show_deleted: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatMessageNameParams {
    /// Message resource name, `spaces/<id>/messages/<id>`.
    pub name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatSearchMessagesParams {
    /// Keywords to search for. Required unless `raw_filter` is set.
    #[serde(default)]
    pub query: String,
    /// Only messages from this user, `users/<id>`.
    #[serde(default)]
    pub sender: Option<String>,
    /// Only messages in this space, `spaces/<id>`.
    #[serde(default)]
    pub space: Option<String>,
    /// Only messages created at or after this RFC3339 time.
    #[serde(default)]
    pub after: Option<String>,
    /// Only messages created before this RFC3339 time.
    #[serde(default)]
    pub before: Option<String>,
    /// Only messages with an attachment.
    #[serde(default)]
    pub has_attachment: bool,
    /// Only unread messages.
    #[serde(default)]
    pub unread: bool,
    /// Only messages that contain a link.
    #[serde(default)]
    pub has_link: bool,
    /// Only messages that mention the user.
    #[serde(default)]
    pub mentions_me: bool,
    /// Sort order, e.g. `create_time desc`.
    #[serde(default)]
    pub order_by: Option<String>,
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
    /// Filter sent to Chat verbatim. Replaces `query` and the structured filters.
    #[serde(default)]
    pub raw_filter: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatDownloadAttachmentParams {
    /// Attachment media name from a message's `attachments[].resource_name`.
    pub resource_name: String,
    /// Destination path inside `FILE_ROOT`. Returns `{ path, size_bytes }`.
    pub dest_path: String,
    /// Replace the destination if it exists. Default false.
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatSendMessageParams {
    /// Space resource name, `spaces/<id>`.
    pub space: String,
    /// Message text, at most 32,000 bytes. Required unless `attachments` is set.
    #[serde(default)]
    pub text: Option<String>,
    /// Reply in this thread, `spaces/<id>/threads/<id>`. Exclusive with `thread_key`.
    #[serde(default)]
    pub thread: Option<String>,
    /// Reply in the thread with this client-chosen key. Exclusive with `thread`.
    #[serde(default)]
    pub thread_key: Option<String>,
    /// With `thread` or `thread_key`: `fallback_new_thread` (default) or `or_fail`.
    #[serde(default)]
    pub reply_mode: Option<ChatReplyMode>,
    /// Files to attach, inside `FILE_ROOT`. 200 MB total.
    #[serde(default)]
    pub attachments: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatUpdateMessageParams {
    /// Message resource name, `spaces/<id>/messages/<id>`.
    pub name: String,
    /// Replacement text, at most 32,000 bytes.
    pub text: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatDeleteMessageParams {
    /// Message resource name, `spaces/<id>/messages/<id>`.
    pub name: String,
    /// Also delete the message's replies. Default false.
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatAddReactionParams {
    /// Message resource name, `spaces/<id>/messages/<id>`.
    pub message: String,
    /// Unicode emoji, e.g. `👍`.
    pub emoji: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatListReactionsParams {
    /// Message resource name, `spaces/<id>/messages/<id>`.
    pub message: String,
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
    /// Raw Chat filter, passed through as-is.
    #[serde(default)]
    pub filter: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatRemoveReactionParams {
    /// Reaction resource name, `spaces/<id>/messages/<id>/reactions/<id>`.
    pub reaction_name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChatGetReadStateParams {
    /// Space resource name for the space read state. Exclusive with `thread`.
    #[serde(default)]
    pub space: Option<String>,
    /// Thread resource name for the thread read state. Exclusive with `space`.
    #[serde(default)]
    pub thread: Option<String>,
}

// ---------------------------------------------------------------------------
// People (Contacts)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleListContactsParams {
    /// Comma-separated field mask, e.g. `names,emailAddresses`. Defaults to a
    /// broad set covering the usual contact card.
    #[serde(default)]
    pub person_fields: Option<String>,
    /// Page size (max 1000).
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
    /// `LAST_MODIFIED_ASCENDING`, `LAST_MODIFIED_DESCENDING`,
    /// `FIRST_NAME_ASCENDING`, or `LAST_NAME_ASCENDING`.
    #[serde(default)]
    pub sort_order: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleGetContactParams {
    /// Contact resource name (`people/c123...`) or the bare ID.
    pub resource_name: String,
    #[serde(default)]
    pub person_fields: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleBatchGetContactsParams {
    /// Up to 200 contact resource names or bare IDs.
    pub resource_names: Vec<String>,
    #[serde(default)]
    pub person_fields: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleSearchContactsParams {
    /// Prefix-matched against names, nicknames, emails, phones and organizations.
    pub query: String,
    #[serde(default)]
    pub person_fields: Option<String>,
    /// Page size (max 30).
    #[serde(default)]
    pub page_size: Option<u32>,
}

/// Shared contact payload: supplied fields are the ones written.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleContactFields {
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
    #[serde(default)]
    pub middle_name: Option<String>,
    #[serde(default)]
    pub nickname: Option<String>,
    /// Email addresses, in order. Replaces every existing address.
    #[serde(default)]
    pub emails: Option<Vec<String>>,
    /// Phone numbers, in order. Replaces every existing number.
    #[serde(default)]
    pub phones: Option<Vec<String>>,
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub job_title: Option<String>,
    /// Free-text note on the contact.
    #[serde(default)]
    pub notes: Option<String>,
    /// `YYYY-MM-DD`, or `--MM-DD` for a birthday with no year.
    #[serde(default)]
    pub birthday: Option<String>,
    /// Postal addresses as single formatted strings.
    #[serde(default)]
    pub addresses: Option<Vec<String>>,
    #[serde(default)]
    pub urls: Option<Vec<String>>,
    /// Raw People `Person` resource. When set, the convenience fields above
    /// are ignored and this is sent verbatim.
    #[serde(default)]
    #[schemars(schema_with = "schema_optional_any_object")]
    pub person: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleCreateContactParams {
    #[serde(flatten)]
    pub fields: PeopleContactFields,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleUpdateContactParams {
    /// Contact resource name (`people/c123...`) or the bare ID.
    pub resource_name: String,
    #[serde(flatten)]
    pub fields: PeopleContactFields,
    /// Concurrency token from a previous read. Fetched automatically when omitted.
    #[serde(default)]
    pub etag: Option<String>,
    /// Comma-separated field mask. Derived from the fields you supply when omitted.
    #[serde(default)]
    pub update_person_fields: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleDeleteContactParams {
    /// Contact resource name (`people/c123...`) or the bare ID.
    pub resource_name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleListContactGroupsParams {
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub page_token: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleGetContactGroupParams {
    /// Group resource name (`contactGroups/xyz`) or the bare ID.
    pub resource_name: String,
    /// How many member resource names to return (0 = none, max 1000).
    #[serde(default)]
    pub max_members: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleCreateContactGroupParams {
    pub name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleUpdateContactGroupParams {
    /// Group resource name (`contactGroups/xyz`) or the bare ID.
    pub resource_name: String,
    pub name: String,
    /// Concurrency token from a previous read. Fetched automatically when omitted.
    #[serde(default)]
    pub etag: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleDeleteContactGroupParams {
    /// Group resource name (`contactGroups/xyz`) or the bare ID.
    pub resource_name: String,
    /// Also delete the contacts in the group, not just the group itself.
    #[serde(default)]
    pub delete_contacts: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PeopleModifyContactGroupMembersParams {
    /// Group resource name (`contactGroups/xyz`) or the bare ID.
    pub resource_name: String,
    /// Contact resource names or bare IDs to add (max 1000 per call).
    #[serde(default)]
    pub add: Vec<String>,
    /// Contact resource names or bare IDs to remove.
    #[serde(default)]
    pub remove: Vec<String>,
}

// ===========================================================================
// Search Console
// ===========================================================================

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchConsoleSiteUrlParams {
    /// Property exactly as Search Console spells it: `sc-domain:example.com` for a Domain property, `https://example.com/` (with trailing slash) for a URL-prefix property. Copy it from `searchconsole_list_sites`.
    pub site_url: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchConsoleListSitemapsParams {
    /// Property exactly as Search Console spells it: `sc-domain:example.com` for a Domain property, `https://example.com/` (with trailing slash) for a URL-prefix property. Copy it from `searchconsole_list_sites`.
    pub site_url: String,
    /// Sitemap index URL. Set to list only the sitemaps referenced by that index.
    #[serde(default)]
    pub sitemap_index: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchConsoleSitemapParams {
    /// Property exactly as Search Console spells it: `sc-domain:example.com` for a Domain property, `https://example.com/` (with trailing slash) for a URL-prefix property. Copy it from `searchconsole_list_sites`.
    pub site_url: String,
    /// Full sitemap URL, e.g. `https://example.com/sitemap.xml`.
    pub feedpath: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchConsoleFilter {
    /// One of `country`, `device`, `page`, `query`, `searchAppearance`.
    pub dimension: String,
    /// One of `equals` (default), `notEquals`, `contains`, `notContains`, `includingRegex`, `excludingRegex`.
    #[serde(default)]
    pub operator: Option<String>,
    /// Value to match. Country is ISO 3166-1 alpha-3 (`CAN`), device is `DESKTOP`, `MOBILE` or `TABLET`, page is a full URL, query is the search string, regex operators take RE2 syntax.
    pub expression: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchConsoleQueryParams {
    /// Property exactly as Search Console spells it: `sc-domain:example.com` for a Domain property, `https://example.com/` (with trailing slash) for a URL-prefix property. Copy it from `searchconsole_list_sites`.
    pub site_url: String,
    /// Inclusive, `YYYY-MM-DD`, Pacific time.
    pub start_date: String,
    /// Inclusive, `YYYY-MM-DD`, Pacific time.
    pub end_date: String,
    /// Group rows by any of `country`, `device`, `page`, `query`, `searchAppearance`, `date`, `hour`. Order sets the order of `keys` in each row. Omit for one aggregate row.
    #[serde(default)]
    pub dimensions: Option<Vec<String>>,
    /// One of `web` (default), `image`, `video`, `news`, `discover`, `googleNews`.
    #[serde(default)]
    pub search_type: Option<String>,
    /// Row filters, all combined with AND.
    #[serde(default)]
    pub filters: Option<Vec<SearchConsoleFilter>>,
    /// One of `auto` (default), `byPage`, `byProperty`, `byNewsShowcasePanel`.
    #[serde(default)]
    pub aggregation_type: Option<String>,
    /// 1 to 25000, default 1000.
    #[serde(default)]
    pub row_limit: Option<u32>,
    /// Zero-based offset for paging, default 0.
    #[serde(default)]
    pub start_row: Option<u32>,
    /// `final` (default) returns only finalized days; `all` also includes fresh data that may still change; `hourly_all` is required when `hour` is a dimension.
    #[serde(default)]
    pub data_state: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchConsoleInspectUrlParams {
    /// Property exactly as Search Console spells it: `sc-domain:example.com` for a Domain property, `https://example.com/` (with trailing slash) for a URL-prefix property. Copy it from `searchconsole_list_sites`.
    pub site_url: String,
    /// Full URL to inspect. Must belong to `site_url`.
    pub inspection_url: String,
    /// BCP-47 code for the result text, default `en-US`.
    #[serde(default)]
    pub language_code: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compose_params_append_signature_defaults_false() {
        let base = json!({"to": [{"email": "you@example.com"}], "body_text": "x"});
        let p: GmailComposeParams = serde_json::from_value(base.clone()).unwrap();
        assert!(!p.append_signature);

        let mut on = base;
        on["append_signature"] = json!(true);
        let p: GmailComposeParams = serde_json::from_value(on).unwrap();
        assert!(p.append_signature);
    }

    #[test]
    fn send_params_flatten_append_signature() {
        let p: GmailSendParams = serde_json::from_value(json!({
            "to": [{"email": "you@example.com"}],
            "body_text": "x",
            "append_signature": true
        }))
        .unwrap();
        assert!(p.compose.append_signature);
    }

    #[test]
    fn get_signature_params_send_as_email_is_optional() {
        let p: GmailGetSignatureParams = serde_json::from_value(json!({})).unwrap();
        assert_eq!(p.send_as_email, None);
        let p: GmailGetSignatureParams =
            serde_json::from_value(json!({"send_as_email": "alias@example.com"})).unwrap();
        assert_eq!(p.send_as_email.as_deref(), Some("alias@example.com"));
    }
}
