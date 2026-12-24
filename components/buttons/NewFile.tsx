"use client";
import {
  VaultEntry,
  importExportedFile,
  refreshEntries,
  resolveOrCreateDirPath,
  writeNewFile,
  writeRawImportedFile,
} from "@/lib/vault";
import { ChangeEvent, useEffect, useMemo, useRef, useState } from "react";

type NewFileProps = {
  className?: string;
  entries: VaultEntry[];
  setEntries: (v: VaultEntry[]) => void;
  password: string;
};

const collectDirPaths = (entries: VaultEntry[], prefix: string): string[] =>
  entries.flatMap((entry) => {
    if (entry.kind !== "directory" || entry.name === null) return [];
    const path = prefix ? `${prefix}/${entry.name}` : entry.name;
    const childPaths = entry.children ? collectDirPaths(entry.children, path) : [];
    return [path, ...childPaths];
  });

type PendingFile = { file: File; subDir: string[] };

// Files picked from a folder carry webkitRelativePath ("top/sub/a.txt"). The
// parent segments become sub-directories under the typed Directory; dropping
// the top segment lets an unzipped backup folder restore onto the vault root.
const toPending = (
  files: File[],
  fromFolder: boolean,
  skipTop: boolean
): PendingFile[] =>
  files
    .filter((f) => f.name !== ".DS_Store")
    .map((file) => {
      const rel = fromFolder ? file.webkitRelativePath : "";
      const parts = rel.split("/").filter((s) => s !== "");
      const dirs = parts.slice(0, -1);
      return { file, subDir: skipTop ? dirs.slice(1) : dirs };
    });

const pickButtonClass =
  "bg-violet-300 dark:bg-violet-600 disabled:opacity-50 hover:bg-violet-400 hover:dark:bg-violet-700 duration-300 font-semibold px-4 py-2 rounded-full text-sm text-violet-700 dark:text-violet-100 transition-all";

const describeSelection = (files: File[], fromFolder: boolean): string => {
  if (files.length === 0) return "Nothing selected";
  const count = `${files.length} file${files.length === 1 ? "" : "s"}`;
  if (fromFolder) {
    const top = files[0].webkitRelativePath.split("/")[0];
    return top ? `${top}/ (${count})` : count;
  }
  return files.length === 1 ? files[0].name : count;
};

const NewFile: React.FC<NewFileProps> = ({
  className,
  entries,
  setEntries,
  password,
}) => {
  const [picked, setPicked] = useState<File[]>([]);
  const [fromFolder, setFromFolder] = useState<boolean>(false);
  const [skipTop, setSkipTop] = useState<boolean>(false);
  const [hasEncFile, setHasEncFile] = useState<boolean>(false);
  const [hasLflFile, setHasLflFile] = useState<boolean>(false);
  const [lflOnly, setLflOnly] = useState<boolean>(false);
  const [dirPath, setDirPath] = useState<string>("");
  const [isEncrypting, setIsEncrypting] = useState<boolean>(false);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);
  const newFiles = useMemo(
    () => toPending(picked, fromFolder, skipTop),
    [picked, fromFolder, skipTop]
  );
  // Creating directories needs the password even when every file is a .lfl.
  const needsPassword = !lflOnly || newFiles.some((p) => p.subDir.length > 0);
  const disabled =
    newFiles.length === 0 || (password === "" && needsPassword) || isEncrypting;
  const dirPaths = useMemo(() => collectDirPaths(entries, ""), [entries]);

  useEffect(() => {
    if (!successMessage) return;
    const timer = setTimeout(() => setSuccessMessage(null), 4000);
    return () => clearTimeout(timer);
  }, [successMessage]);

  const onChange =
    (folder: boolean) => (event: ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(event.currentTarget.files ?? []).filter(
      (f) => f.name !== ".DS_Store"
    );
    // Only one of the two inputs feeds the queue at a time.
    const other = folder ? fileInputRef.current : folderInputRef.current;
    if (other) other.value = "";
    setFromFolder(folder);
    setPicked(files);
    const encFiles = files.filter((f) => f.name.endsWith(".enc"));
    const lflFiles = files.filter((f) => f.name.endsWith(".lfl"));
    setHasEncFile(encFiles.length > 0);
    setHasLflFile(lflFiles.length > 0);
    setLflOnly(files.length > 0 && lflFiles.length === files.length);
  };

  const encryptFiles = async () => {
    setIsEncrypting(true);
    setSuccessMessage(null);
    try {
      const segments = dirPath.split("/").filter((s) => s.trim() !== "");
      const dirCache = new Map<string, string[]>();
      const resolveParent = async (subDir: string[]) => {
        const key = subDir.join("/");
        let cached = dirCache.get(key);
        if (!cached) {
          cached = await resolveOrCreateDirPath([...segments, ...subDir], password);
          dirCache.set(key, cached);
        }
        return cached;
      };

      for (const { file, subDir } of newFiles) {
        const parentPath = await resolveParent(subDir);
        if (file.name.endsWith(".lfl")) {
          const bytes = new Uint8Array(await file.arrayBuffer());
          await importExportedFile(parentPath, bytes);
        } else if (file.name.endsWith(".enc")) {
          const nameWithoutExt = file.name.replace(/\.enc$/, "");
          const rawBytes = new Uint8Array(await file.arrayBuffer());
          await writeRawImportedFile(parentPath, nameWithoutExt, rawBytes, password);
        } else {
          const plainData = new Uint8Array(await file.arrayBuffer());
          await writeNewFile(parentPath, file.name, plainData, password);
        }
      }

      const rootEntries = await refreshEntries([], password, entries);
      setEntries(rootEntries);

      const count = newFiles.length;
      if (fileInputRef.current) fileInputRef.current.value = "";
      if (folderInputRef.current) folderInputRef.current.value = "";
      setPicked([]);
      setHasEncFile(false);
      setHasLflFile(false);
      setLflOnly(false);
      setSuccessMessage(
        `✅ ${count} file${count === 1 ? "" : "s"} saved successfully.`
      );
    } catch (e) {
      console.error(e);
      alert(e instanceof Error ? e.message : "failed to save file(s)!");
    } finally {
      setIsEncrypting(false);
    }
  };

  return (
    <div className={className}>
      <div className="flex flex-col gap-2 grow">
        <input
          className="hidden"
          type="file"
          multiple
          ref={fileInputRef}
          onChange={onChange(false)}
        />
        <input
          className="hidden"
          type="file"
          ref={(el) => {
            folderInputRef.current = el;
            el?.setAttribute("webkitdirectory", "");
          }}
          onChange={onChange(true)}
        />
        {/* One input can't offer both files and folders, so two buttons
            drive two hidden inputs and share a single selection summary. */}
        <div className="flex flex-wrap gap-2 items-center">
          <button
            type="button"
            className={pickButtonClass}
            disabled={isEncrypting}
            onClick={() => fileInputRef.current?.click()}
          >
            Files
          </button>
          <button
            type="button"
            className={pickButtonClass}
            disabled={isEncrypting}
            onClick={() => folderInputRef.current?.click()}
          >
            Folder
          </button>
          <span className="break-all min-w-0 text-sm" aria-live="polite">
            {describeSelection(picked, fromFolder)}
          </span>
        </div>
        {fromFolder && picked.length > 0 ? (
          <label className="flex gap-2 items-center text-sm">
            <input
              type="checkbox"
              checked={skipTop}
              onChange={(e) => setSkipTop(e.target.checked)}
            />
            Skip the top-level folder name (e.g. restoring an unzipped backup)
          </label>
        ) : null}
        <label className="flex gap-4 items-center">
          <div>Directory:</div>
          <div className="relative">
            <span className="absolute inset-y-0 left-0 flex items-center pl-4 text-gray-500">
              /
            </span>
            <input
              className="bg-slate-100 dark:bg-slate-800 grow focus-visible:outline focus-visible:outline-2 focus-visible:outline-violet-500 pl-6 pr-4 py-2 rounded-full w-full"
              type="text"
              placeholder="path/to/dir (optional)"
              autoCapitalize="off"
              autoCorrect="off"
              spellCheck={false}
              list="dir-path-list"
              onChange={(event) => setDirPath(event.target.value)}
            />
            <datalist id="dir-path-list">
              {dirPaths.map((path) => (
                <option key={path} value={path} />
              ))}
            </datalist>
          </div>
        </label>
        {hasEncFile ? (
          <div>
            ℹ️ <code>.enc</code> file(s): content is stored as-is and cannot
            be previewed in-app, but the filename will still be encrypted
            with your password.
          </div>
        ) : null}
        {hasLflFile ? (
          <div>
            ℹ️ <code>.lfl</code> file(s) previously exported from this app
            will be restored as-is.
          </div>
        ) : null}
        {successMessage ? (
          <div className="text-green-600 dark:text-green-400 font-semibold">
            {successMessage}
          </div>
        ) : null}
      </div>
      <div className="flex grow justify-end">
        <button
          className="bg-violet-300 dark:bg-violet-600 disabled:bg-slate-500 disabled:dark:bg-slate-600 hover:bg-violet-400 hover:dark:bg-violet-700 duration-300 font-semibold px-4 py-2 rounded-full text-violet-700 dark:text-violet-100 hover:dark:text-violet-100 disabled:text-slate-600 disabled:dark:text-slate-400 transition-all"
          disabled={disabled}
          onClick={encryptFiles}
        >
          {isEncrypting
            ? "encrypting..."
            : lflOnly
            ? "load"
            : hasEncFile || hasLflFile
            ? "encrypt/load"
            : "encrypt"}
        </button>
      </div>
    </div>
  );
};

export default NewFile;
