// Cuts a native release whose host blob is signed here, with the local host-author.key,
// and compiled by .github/workflows/release.yml. Builds and signs the host blobs, runs the
// JS suite and the native one on Linux and Windows, tags HEAD as v<package.json version>,
// opens a draft release carrying host.skb.gz and the browser's host-web.skb, and starts the
// workflow, which attaches the binaries to that draft for review and publish.
import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repo = resolve(root, "..");
const tag = "v" + JSON.parse(readFileSync(resolve(root, "package.json"), "utf8")).version;
const run = (cmd, cwd = repo) => execSync(cmd, { cwd, stdio: "inherit" });
const read = (cmd) => execSync(cmd, { cwd: repo, encoding: "utf8" }).trim();

// The binaries are compiled from the tagged commit, so it must be exactly what is built here.
const dirty = () => read("git status --porcelain --untracked-files=no");
if (dirty()) throw new Error("working tree is not clean; commit first");
const head = read("git rev-parse HEAD");
// Only a published tag is binding: a local one left by a failed run is moved to HEAD.
const published = read(`git ls-remote origin refs/tags/${tag}`).split("\t")[0];
if (published && published !== head) throw new Error(`${tag} is already published on another commit`);

run("npm test", root);
run("npm run build:native", root);
run("npm run test:native", root);
// The tests take minutes, long enough to edit or commit something.
if (dirty() || read("git rev-parse HEAD") !== head) throw new Error("the tree changed during the release; start over");
run(`git tag -f ${tag}`);
run(`git push origin ${tag}`);
run(`gh release create ${tag} --draft --verify-tag --title ${tag} --generate-notes native/host.skb.gz WASM/build/host-web.skb`);
run(`gh workflow run release.yml -f tag=${tag}`);
console.log(`\n${tag}: draft release created, binaries building (gh run watch)`);
