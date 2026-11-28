const SOURCE_FILE = /\.(?:[cm]?js|jsx|tsx?)$/i;
const MAX_FILES = 5000;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_TOTAL_BYTES = 256 * 1024 * 1024;
const DOWNLOAD_BATCH_SIZE = 16;
const API_ROOT = "https://api.github.com";

export function parseGitHubRepository(input) {
  const value = input.trim();
  let owner;
  let repository;
  let ref;

  if (/^https?:\/\//i.test(value)) {
    let url;
    try {
      url = new URL(value);
    } catch {
      throw new Error("Invalid GitHub repository URL.");
    }
    if (url.protocol !== "https:" || url.hostname.toLowerCase() !== "github.com" || url.username || url.password) {
      throw new Error("Only public repositories on https://github.com are supported.");
    }
    if (url.search || url.hash) throw new Error("Remove query strings and fragments from the GitHub URL.");
    const parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);
    if (parts.length !== 2 && !(parts.length === 4 && parts[2] === "tree")) {
      throw new Error("Use https://github.com/owner/repository or https://github.com/owner/repository/tree/ref.");
    }
    [owner, repository] = parts;
    if (parts.length === 4) ref = parts[3];
  } else {
    return null;
  }

  repository = repository.replace(/\.git$/i, "");
  if (!/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(repository) || owner === "." || owner === ".." || repository === "." || repository === "..") {
    throw new Error("Invalid GitHub owner or repository name.");
  }
  if (ref && (!/^[\w.-]+$/.test(ref) || ref.startsWith("-") || ref.includes(".."))) {
    throw new Error("Use a single-segment GitHub branch or tag name.");
  }
  return { owner, repository, ref };
}

async function githubJson(url, fetchImpl) {
  const response = await fetchImpl(url, {
    headers: {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "pi-security-scanner",
    },
  });
  if (!response.ok) {
    if (response.status === 404) throw new Error("GitHub repository or ref was not found (private repositories are not supported).");
    if (response.status === 403 || response.status === 429) throw new Error("GitHub API rate limit reached. Try again later.");
    throw new Error(`GitHub API request failed with HTTP ${response.status}.`);
  }
  return response.json();
}

async function readLimitedText(response, filePath) {
  const declaredSize = Number(response.headers.get("content-length"));
  if (Number.isFinite(declaredSize) && declaredSize > MAX_FILE_BYTES) {
    throw new Error(`Repository file exceeds the 1 MiB scan limit: ${filePath}`);
  }
  if (!response.body) {
    const text = await response.text();
    if (new TextEncoder().encode(text).byteLength > MAX_FILE_BYTES) {
      throw new Error(`Repository file exceeds the 1 MiB scan limit: ${filePath}`);
    }
    return text;
  }

  const reader = response.body.getReader();
  const chunks = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > MAX_FILE_BYTES) {
        await reader.cancel();
        throw new Error(`Repository file exceeds the 1 MiB scan limit: ${filePath}`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

export async function fetchGitHubSourceFiles(input, { fetchImpl = globalThis.fetch, onProgress } = {}) {
  if (typeof fetchImpl !== "function") throw new Error("This runtime does not provide fetch().");
  const repository = parseGitHubRepository(input);
  if (!repository) throw new Error("Provide a GitHub repository URL.");

  const base = `${API_ROOT}/repos/${encodeURIComponent(repository.owner)}/${encodeURIComponent(repository.repository)}`;
  const metadata = await githubJson(base, fetchImpl);
  const ref = repository.ref || metadata.default_branch;
  if (!ref) throw new Error("Could not determine the repository's default branch.");
  const commit = await githubJson(`${base}/commits/${encodeURIComponent(ref)}`, fetchImpl);
  if (!commit.sha) throw new Error("GitHub did not return a commit for the requested ref.");
  const tree = await githubJson(`${base}/git/trees/${encodeURIComponent(commit.sha)}?recursive=1`, fetchImpl);
  if (tree.truncated) throw new Error("GitHub truncated the repository file listing; this repository cannot be scanned completely.");

  const files = (tree.tree || []).filter((entry) => entry.type === "blob" && SOURCE_FILE.test(entry.path));
  if (files.length > MAX_FILES) {
    throw new Error(`Repository has ${files.length} source files; the scan limit is ${MAX_FILES}. No partial scan was reported.`);
  }
  for (const file of files) {
    if (typeof file.size === "number" && file.size > MAX_FILE_BYTES) {
      throw new Error(`Repository file exceeds the 1 MiB scan limit: ${file.path}`);
    }
  }
  const declaredTotal = files.reduce((total, file) => total + (file.size || 0), 0);
  if (declaredTotal > MAX_TOTAL_BYTES) {
    throw new Error("Repository source files exceed the 256 MiB total scan limit. No partial scan was reported.");
  }

  const results = [];
  let downloadedBytes = 0;
  for (let start = 0; start < files.length; start += DOWNLOAD_BATCH_SIZE) {
    const batch = files.slice(start, start + DOWNLOAD_BATCH_SIZE);
    const downloaded = await Promise.all(batch.map(async (file) => {
      const rawPath = file.path.split("/").map(encodeURIComponent).join("/");
      const response = await fetchImpl(`https://raw.githubusercontent.com/${encodeURIComponent(repository.owner)}/${encodeURIComponent(repository.repository)}/${commit.sha}/${rawPath}`);
      if (!response.ok) throw new Error(`Could not download repository file ${file.path} (HTTP ${response.status}).`);
      const content = await readLimitedText(response, file.path);
      return { path: file.path, content, byteLength: new TextEncoder().encode(content).byteLength };
    }));
    downloadedBytes += downloaded.reduce((total, file) => total + file.byteLength, 0);
    if (downloadedBytes > MAX_TOTAL_BYTES) {
      throw new Error("Repository source files exceed the 256 MiB total scan limit. No partial scan was reported.");
    }
    results.push(...downloaded);
    onProgress?.(results.length, files.length);
  }

  return {
    owner: repository.owner,
    repository: repository.repository,
    ref,
    files: results.map(({ path, content }) => ({ path, content })),
  };
}
