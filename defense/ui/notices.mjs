import {readFile, writeFile} from "node:fs/promises";

const notices = [];
for (const name of ["react", "react-dom", "scheduler", "tailwindcss"]) {
    const base = new URL(`./node_modules/${name}/`, import.meta.url);
    const {version} = JSON.parse(await readFile(new URL("package.json", base), "utf8"));
    const license = await readFile(new URL("LICENSE", base), "utf8");
    notices.push(`${name} ${version}\n\n${license.trim()}`);
}
await writeFile(new URL("../static/third-party.txt", import.meta.url), notices.join("\n\n") + "\n");
