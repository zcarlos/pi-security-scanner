import test from "node:test";
import assert from "node:assert/strict";
import { fetchGitHubSourceFiles, parseGitHubRepository } from "../src/github.js";

test("parses repository and branch URLs", () => {
  assert.equal(parseGitHubRepository("owner/repo"), null);
  assert.deepEqual(parseGitHubRepository("https://github.com/owner/repo/tree/main"), {
    owner: "owner",
    repository: "repo",
    ref: "main",
  });
  assert.equal(parseGitHubRepository("C:\\project\\extension.js"), null);
});

test("rejects non-GitHub URLs and unsupported repository URLs", () => {
  assert.throws(() => parseGitHubRepository("http://github.com/owner/repo"), /Only public repositories/);
  assert.throws(() => parseGitHubRepository("https://github.com/owner/repo/pull/12"), /Use https:\/\/github.com/);
});

test("fetches public source files at the requested commit without executing them", async () => {
  const requests = [];
  const fetchImpl = async (url) => {
    requests.push(String(url));
    if (String(url).endsWith("/repos/owner/repo")) {
      return Response.json({ default_branch: "main" });
    }
    if (String(url).endsWith("/commits/main")) {
      return Response.json({ sha: "abc123" });
    }
    if (String(url).includes("/git/trees/abc123?recursive=1")) {
      return Response.json({
        truncated: false,
        tree: [
          { type: "blob", path: "src/index.js", size: 15 },
          { type: "blob", path: "README.md", size: 20 },
        ],
      });
    }
    if (String(url).includes("raw.githubusercontent.com/owner/repo/abc123/src/index.js")) {
      return new Response("eval(input);");
    }
    throw new Error(`Unexpected request: ${url}`);
  };

  const result = await fetchGitHubSourceFiles("https://github.com/owner/repo", { fetchImpl });
  assert.equal(result.ref, "main");
  assert.deepEqual(result.files, [{ path: "src/index.js", content: "eval(input);" }]);
  assert.equal(requests.length, 4);
});

test("supports repositories with more than 100 source files", async () => {
  const fetchImpl = async (url) => {
    if (String(url).endsWith("/repos/owner/repo")) return Response.json({ default_branch: "main" });
    if (String(url).endsWith("/commits/main")) return Response.json({ sha: "abc123" });
    if (String(url).includes("/git/trees/abc123?recursive=1")) {
      return Response.json({
        truncated: false,
        tree: Array.from({ length: 101 }, (_, index) => ({
          type: "blob",
          path: `src/file-${index}.js`,
          size: 10,
        })),
      });
    }
    return new Response("const safe = true;");
  };

  const progress = [];
  const result = await fetchGitHubSourceFiles("https://github.com/owner/repo", {
    fetchImpl,
    onProgress: (completed, total) => progress.push([completed, total]),
  });
  assert.equal(result.files.length, 101);
  assert.deepEqual(progress.at(-1), [101, 101]);
});

test("fails rather than reporting a partial scan when repository is over the file limit", async () => {
  const fetchImpl = async (url) => {
    if (String(url).endsWith("/repos/owner/repo")) return Response.json({ default_branch: "main" });
    if (String(url).endsWith("/commits/main")) return Response.json({ sha: "abc123" });
    return Response.json({
      truncated: false,
      tree: Array.from({ length: 5001 }, (_, index) => ({
        type: "blob",
        path: `src/file-${index}.js`,
        size: 10,
      })),
    });
  };

  await assert.rejects(
    fetchGitHubSourceFiles("https://github.com/owner/repo", { fetchImpl }),
    /scan limit is 5000\. No partial scan was reported/,
  );
});

test("fails when GitHub truncates the repository tree", async () => {
  const fetchImpl = async (url) => {
    if (String(url).endsWith("/repos/owner/repo")) return Response.json({ default_branch: "main" });
    if (String(url).endsWith("/commits/main")) return Response.json({ sha: "abc123" });
    return Response.json({ truncated: true, tree: [] });
  };

  await assert.rejects(
    fetchGitHubSourceFiles("https://github.com/owner/repo", { fetchImpl }),
    /truncated the repository file listing/,
  );
});
