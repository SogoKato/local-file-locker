"use client";

import { getMimeType } from "@/lib/mime";
import { getPreviewKind } from "@/lib/preview";
import {
  collectFolderForDownload,
  deleteEntry as vaultDeleteEntry,
  exportEntry,
  listEntries,
  openFileContent,
  refreshEntries,
  VaultEntry,
  VaultFileEntry,
} from "@/lib/vault";
import * as exportScratch from "@/lib/exportScratch";
import { makeZip, predictLength } from "client-zip";
import { JSX, useCallback, useEffect, useMemo, useRef, useState } from "react";

type FinderProps = {
  className?: string;
  entries: VaultEntry[];
  setEntries: (v: VaultEntry[]) => void;
  password: string;
};

// Revoking a blob URL right after click() can abort the transfer it just
// started, which is exactly the large-file case this export path exists for.
// Object URLs die with the document anyway, so the delay only bounds how long
// a stale one keeps its file alive.
const DOWNLOAD_URL_TTL_MS = 60_000;

const startDownload = (blob: Blob, filename: string) => {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  document.body.appendChild(a);
  a.download = filename;
  a.href = url;
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), DOWNLOAD_URL_TTL_MS);
};

// Which folder is being zipped, so only the button that started it reports
// progress. total === 0 means collectFolderForDownload is still walking the
// tree: every entry it meets needs its name decrypted, and each one not
// already cached costs a 600k-iteration PBKDF2 (salts are per-entry, so no
// key can be reused). Nothing streams until that finishes, so the two phases
// are worth telling apart on screen.
type ZipProgress = { pathKey: string; written: number; total: number };

const zipLabel = (progress: ZipProgress | null, key: string, idle: string): string => {
  if (progress === null || progress.pathKey !== key) return idle;
  if (progress.total === 0) return "preparing...";
  return `zipping ${Math.floor((progress.written / progress.total) * 100)}%`;
};

// Row actions are icon-only so three of them fit a phone-width row. The
// accessible name lives in aria-label/title; 40px keeps the tap target usable.
const ICON_PATHS = {
  download: "M12 3v12m0 0l-4-4m4 4l4-4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2",
  unlock:
    "M7 11V8a5 5 0 019.5-2.2M6 11h12a1 1 0 011 1v8a1 1 0 01-1 1H6a1 1 0 01-1-1v-8a1 1 0 011-1z",
  trash:
    "M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 002 2h6a2 2 0 002-2l1-12M9 7V4h6v3",
} as const;

const iconButtonClass = (hover: "violet" | "red") =>
  "bg-slate-300 dark:bg-slate-600 disabled:opacity-50 duration-300 flex h-10 items-center justify-center ml-2 rounded-full shrink-0 transition-all w-10 " +
  (hover === "red"
    ? "hover:bg-red-300 hover:dark:bg-red-600 hover:text-red-700 hover:dark:text-red-100"
    : "hover:bg-violet-400 hover:dark:bg-violet-700 hover:text-violet-700 hover:dark:text-violet-100");

const Icon: React.FC<{ name: keyof typeof ICON_PATHS }> = ({ name }) => (
  <svg
    aria-hidden="true"
    className="h-5 w-5"
    fill="none"
    stroke="currentColor"
    strokeLinecap="round"
    strokeLinejoin="round"
    strokeWidth={2}
    viewBox="0 0 24 24"
  >
    <path d={ICON_PATHS[name]} />
  </svg>
);

const formatBytes = (bytes: number): string => {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(unit === 0 || value >= 10 ? 0 : 1)} ${units[unit]}`;
};

const pathKey = (entry: VaultEntry): string => entry.opaquePath.join("/");
const displayName = (entry: VaultEntry): string => entry.name ?? `🔒 ${entry.opaqueId.slice(0, 8)}`;

const Finder: React.FC<FinderProps> = ({
  className,
  entries,
  setEntries,
  password,
}) => {
  const [visible, setVisible] = useState<boolean>(false);
  const [preview, setPreview] = useState<JSX.Element>();
  const [previewPath, setPreviewPath] = useState<string | null>(null);
  const [zipProgress, setZipProgress] = useState<ZipProgress | null>(null);
  const isZipping = zipProgress !== null;
  const previewObjectUrlRef = useRef<string | null>(null);

  const revokePreviewObjectUrl = useCallback(() => {
    if (previewObjectUrlRef.current) {
      URL.revokeObjectURL(previewObjectUrlRef.current);
      previewObjectUrlRef.current = null;
    }
  }, []);

  const closePreview = useCallback(() => {
    revokePreviewObjectUrl();
    setVisible(false);
  }, [revokePreviewObjectUrl]);

  useEffect(() => () => revokePreviewObjectUrl(), [revokePreviewObjectUrl]);

  // Discard archives the last session left behind (see lib/exportScratch).
  useEffect(() => {
    void exportScratch.sweep();
  }, []);

  const downloadEntry = async (entry: VaultFileEntry) => {
    const { blob, filename } = await exportEntry(entry);
    startDownload(blob, filename);
  };

  // Saves the decrypted bytes under the real filename. Unlike downloadEntry
  // this writes plaintext to the user's disk, so it is a separate, explicit
  // action. Reuses the preview's cached plaintext when present but does not
  // cache a fresh decrypt (it would pin the file in memory for no reason).
  const downloadDecrypted = async (entry: VaultFileEntry) => {
    if (entry.name === null) return;
    try {
      const plain = entry.plainData ?? (await openFileContent(entry, password));
      startDownload(new Blob([plain], { type: getMimeType(plain) }), entry.name);
    } catch (e) {
      console.error(e);
      alert("failed to decrypt! (wrong password?)");
    }
  };

  // Zips a folder's contents exactly as stored on disk (still encrypted) -
  // no password needed, so locked entries are included too, just named
  // after their opaque id instead of their real name.
  //
  // The archive goes to disk and comes back as a File rather than being
  // collected into a Blob: streaming it through OPFS is what keeps peak
  // memory independent of how big the folder is.
  const downloadFolderAsZip = async (opaquePath: string[], zipBaseName: string) => {
    const key = opaquePath.join("/");
    setZipProgress({ pathKey: key, written: 0, total: 0 });
    try {
      const items = await collectFolderForDownload(opaquePath, password);
      if (items.length === 0) {
        alert("This folder has no files to download.");
        return;
      }

      // Every entry's Blob.size is exactly what it contributes to the
      // archive, so this is the real byte count rather than an estimate.
      const total = Number(
        predictLength(
          items.map((item) => ({ name: item.relativePath, size: item.input.size }))
        )
      );

      // Staging the archive on disk means the vault's bytes exist twice
      // until the download finishes. estimate() reports headroom against
      // the origin's quota, which on Safari can be much larger than the
      // device's actual free space - this catches the common case, not
      // every case.
      const { quota, usage } = await navigator.storage.estimate();
      if (quota !== undefined && usage !== undefined && quota - usage < total) {
        alert(
          "Not enough room to build this archive.\n\n" +
            `needs: ${formatBytes(total)}\navailable: ${formatBytes(quota - usage)}`
        );
        return;
      }

      let lastPct = -1;
      const archive = await exportScratch.writeZip(
        makeZip(items.map((item) => ({ name: item.relativePath, input: item.input }))),
        (written) => {
          const pct = Math.floor((written / total) * 100);
          if (pct === lastPct) return; // at most one render per percent
          lastPct = pct;
          setZipProgress({ pathKey: key, written, total });
        }
      );
      startDownload(archive, `${zipBaseName}.zip`);
    } catch (e) {
      console.error(e);
      alert("failed to build the zip download!");
    } finally {
      setZipProgress(null);
    }
  };

  const showUnsupportedPreview = (entry: VaultFileEntry, message: string, mimeType?: string) => {
    setPreview(
      <div className="bg-slate-950 max-w-md p-8 rounded text-slate-50 z-10">
        <div className="font-semibold">{displayName(entry)}</div>
        <div className="text-slate-400 text-sm mt-1">
          {entry.size.toLocaleString()} bytes
        </div>
        {mimeType ? (
          <div className="text-slate-400 text-sm">
            {mimeType === "application/octet-stream" ? "unknown" : mimeType}
          </div>
        ) : null}
        <p className="mt-4">{message}</p>
        <button
          className="bg-slate-700 hover:bg-violet-700 duration-300 font-semibold mt-4 px-4 py-2 rounded-full text-sm transition-all"
          onClick={() => downloadEntry(entry)}
        >
          download
        </button>
      </div>
    );
    setPreviewPath(pathKey(entry));
    setVisible(true);
  };

  const openEntry = useCallback(async (entry: VaultEntry) => {
    if (entry.kind === "file") {
      if (entry.name === null) return; // locked: current password doesn't unlock this entry

      if (entry.contentFormat !== "v2-framed") {
        showUnsupportedPreview(
          entry,
          "This file was imported without in-app encryption and cannot be previewed here."
        );
        return;
      }

      if (entry.plainData === null) {
        try {
          entry.plainData = await openFileContent(entry, password);
        } catch (e) {
          console.error(e);
          alert("failed to decrypt! (wrong password?)");
          return;
        }
        setEntries([...entries]);
      }

      revokePreviewObjectUrl();

      const mimeType = getMimeType(entry.plainData);
      const blob = new Blob([entry.plainData], { type: mimeType });

      switch (getPreviewKind(mimeType)) {
        case "image":
        case "svg": {
          const reader = new FileReader();
          reader.onload = (event) => {
            if (typeof event.target?.result === "string") {
              setPreview(
                <img
                  className="max-h-dvh max-w-dvw z-10"
                  alt={displayName(entry)}
                  src={event.target.result}
                />
              );
              setPreviewPath(pathKey(entry));
              setVisible(true);
            }
          };
          reader.readAsDataURL(blob);
          break;
        }
        case "text": {
          const reader = new FileReader();
          reader.onload = (event) => {
            if (typeof event.target?.result === "string") {
              setPreview(
                <pre className="bg-slate-950 break-all max-h-full max-w-full overflow-x-scroll p-8 text-slate-50 text-wrap whitespace-pre-wrap z-10">
                  {event.target.result}
                </pre>
              );
              setPreviewPath(pathKey(entry));
              setVisible(true);
            }
          };
          reader.readAsText(blob);
          break;
        }
        case "audio": {
          const url = URL.createObjectURL(blob);
          previewObjectUrlRef.current = url;
          setPreview(<audio className="z-10" controls src={url} />);
          setPreviewPath(pathKey(entry));
          setVisible(true);
          break;
        }
        case "video": {
          const url = URL.createObjectURL(blob);
          previewObjectUrlRef.current = url;
          setPreview(
            <video
              className="max-h-dvh max-w-dvw z-10"
              controls
              src={url}
            />
          );
          setPreviewPath(pathKey(entry));
          setVisible(true);
          break;
        }
        case "pdf": {
          const url = URL.createObjectURL(blob);
          previewObjectUrlRef.current = url;
          setPreview(
            <iframe
              className="bg-white h-[90dvh] w-[90dvw] z-10"
              title={displayName(entry)}
              src={url}
            />
          );
          setPreviewPath(pathKey(entry));
          setVisible(true);
          break;
        }
        case "unsupported": {
          showUnsupportedPreview(entry, "No preview available for this file type.", mimeType);
          break;
        }
      }
    } else if (entry.kind === "directory") {
      if (entry.children !== undefined) {
        entry.children = undefined;
      } else {
        entry.children = await listEntries(entry.opaquePath, password);
      }
      setEntries([...entries]);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [entries, password, setEntries, revokePreviewObjectUrl]);

  const previewFiles = useMemo(() => {
    const flattenFiles = (targetEntries: VaultEntry[]): VaultFileEntry[] =>
      targetEntries.flatMap((targetEntry) => {
        if (targetEntry.kind === "file") return [targetEntry];
        if (targetEntry.children) return flattenFiles(targetEntry.children);
        return [];
      });
    return flattenFiles(entries);
  }, [entries]);

  const previewIndex = useMemo(
    () => previewFiles.findIndex((entry) => pathKey(entry) === previewPath),
    [previewFiles, previewPath]
  );

  const movePreview = useCallback(
    (offset: -1 | 1): boolean => {
      if (previewIndex === -1) return false;
      const target = previewFiles[previewIndex + offset];
      if (target) {
        void openEntry(target);
        return true;
      }
      return false;
    },
    [openEntry, previewFiles, previewIndex]
  );

  useEffect(() => {
    if (!visible) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        closePreview();
      } else if (event.key === "ArrowLeft") {
        if (movePreview(-1)) event.preventDefault();
      } else if (event.key === "ArrowRight") {
        if (movePreview(1)) event.preventDefault();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [visible, movePreview, closePreview]);

  const deleteEntry = async (entry: VaultEntry) => {
    if (!confirm(`Are you sure want to delete "${displayName(entry)}"?`)) return;
    await vaultDeleteEntry(entry);
    refreshEntries([], password, entries).then((rootEntries) => setEntries(rootEntries));
  };

  const makeEntryList = (accumulator: JSX.Element[], entry: VaultEntry) => {
    const liClassName =
      "border-b last:border-0 border-slate-400 dark:border-slate-500 flex flex-wrap sm:flex-nowrap gap-1 items-center justify-between mb-1 last:mb-0 pl-2 py-2";
    const locked = entry.kind === "file" && entry.name === null;

    const action =
      entry.kind === "file" ? (
        <div className="flex grow items-center justify-end">
          <div>{entry.size.toLocaleString()} bytes</div>
          <button
            aria-label="Download (still encrypted)"
            className={iconButtonClass("violet")}
            title="Download (still encrypted)"
            onClick={() => downloadEntry(entry)}
          >
            <Icon name="download" />
          </button>
          {entry.contentFormat === "v2-framed" && !locked ? (
            <button
              aria-label="Save decrypted file (plaintext)"
              className={iconButtonClass("violet")}
              title="Save decrypted file (plaintext)"
              onClick={() => downloadDecrypted(entry)}
            >
              <Icon name="unlock" />
            </button>
          ) : null}
          <button
            aria-label="Delete"
            className={iconButtonClass("red")}
            title="Delete"
            onClick={() => deleteEntry(entry)}
          >
            <Icon name="trash" />
          </button>
        </div>
      ) : (
        <div className="flex grow items-center justify-end">
          {zipProgress?.pathKey === pathKey(entry) ? (
            // Progress is text, so the active button widens instead of
            // showing the icon; the others stay icons.
            <button
              className="bg-slate-300 dark:bg-slate-600 flex font-semibold h-10 items-center ml-2 opacity-50 px-4 rounded-full text-sm"
              disabled
            >
              {zipLabel(zipProgress, pathKey(entry), "")}
            </button>
          ) : (
            <button
              aria-label="Download folder as zip (still encrypted)"
              className={iconButtonClass("violet")}
              disabled={isZipping}
              title="Download folder as zip (still encrypted)"
              onClick={() => downloadFolderAsZip(entry.opaquePath, entry.name ?? entry.opaqueId)}
            >
              <Icon name="download" />
            </button>
          )}
          <button
            aria-label="Delete"
            className={iconButtonClass("red")}
            title="Delete"
            onClick={() => deleteEntry(entry)}
          >
            <Icon name="trash" />
          </button>
        </div>
      );

    accumulator.push(
      <li className={liClassName} key={pathKey(entry)}>
        <div
          className={
            "flex grow justify-between" +
            (locked ? " cursor-not-allowed opacity-60" : " cursor-pointer")
          }
          onClick={() => openEntry(entry)}
        >
          <div className="font-semibold">
            {entry.kind === "directory" ? "📁 " : ""}
            {displayName(entry)}
          </div>
        </div>
        {action}
      </li>
    );

    if (
      entry.kind === "directory" &&
      entry.children &&
      entry.children.length > 0
    ) {
      accumulator.push(
        <li className={liClassName} key={`${pathKey(entry)}--sub`}>
          <ul className="grow">{entry.children.reduce(makeEntryList, [])}</ul>
        </li>
      );
    }

    return accumulator;
  };

  const entryList = entries.reduce(makeEntryList, []);

  return (
    <div className={className}>
      {entries.length > 0 ? (
        <div className="flex justify-end mb-2">
          <button
            className="bg-slate-300 dark:bg-slate-600 disabled:opacity-50 hover:bg-violet-400 hover:dark:bg-violet-700 duration-300 font-semibold px-4 py-2 rounded-full hover:text-violet-700 hover:dark:text-violet-100 text-sm transition-all"
            disabled={isZipping}
            onClick={() => downloadFolderAsZip([], "vault")}
          >
            {zipLabel(zipProgress, "", "download all (.zip)")}
          </button>
        </div>
      ) : null}
      <ul>{entryList}</ul>
      <div
        className={
          "duration-300 fixed flex group h-dvh items-center justify-center left-0 top-0 transition-all w-dvw" +
          (visible ? " opacity-100 visible" : " collapse opacity-0")
        }
      >
        <div
          className="absolute bg-black h-full opacity-50 w-full z-0"
          onClick={closePreview}
        />
        {previewFiles.length > 1 ? (
          <>
            <button
              type="button"
              className="absolute disabled:opacity-0 disabled:pointer-events-none duration-300 flex h-full items-center justify-center left-0 transition-all w-[20vw] z-20 group/prev hover:bg-white/5"
              onClick={() => movePreview(-1)}
              aria-label="Previous file"
              disabled={previewIndex <= 0}
            >
              <span className="bg-black/40 backdrop-blur-sm duration-300 flex h-12 items-center justify-center rounded-full text-white/70 transition-all w-12 group-hover/prev:bg-black/60 group-hover/prev:scale-110 group-hover/prev:text-white">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className="h-6 w-6" aria-hidden="true" focusable="false">
                  <polyline points="15 18 9 12 15 6" />
                </svg>
              </span>
            </button>
            <button
              type="button"
              className="absolute disabled:opacity-0 disabled:pointer-events-none duration-300 flex h-full items-center justify-center right-0 transition-all w-[20vw] z-20 group/next hover:bg-white/5"
              onClick={() => movePreview(1)}
              aria-label="Next file"
              disabled={previewIndex >= previewFiles.length - 1}
            >
              <span className="bg-black/40 backdrop-blur-sm duration-300 flex h-12 items-center justify-center rounded-full text-white/70 transition-all w-12 group-hover/next:bg-black/60 group-hover/next:scale-110 group-hover/next:text-white">
                <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className="h-6 w-6" aria-hidden="true" focusable="false">
                  <polyline points="9 18 15 12 9 6" />
                </svg>
              </span>
            </button>
          </>
        ) : null}
        {preview}
        <button
          type="button"
          className="absolute bg-red-500 duration-300 h-12 hover:bg-red-600 m-1 right-0 rounded-full text-3xl text-white top-0 transition-colors w-12 z-30"
          onClick={closePreview}
          aria-label="Close preview"
        >
          ×
        </button>
      </div>
    </div>
  );
};

export default Finder;
