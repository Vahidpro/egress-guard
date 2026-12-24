import { defineConfig } from "tsup";

function externalizeCorePlugin(ext: ".js" | ".cjs") {
  return {
    name: "externalize-core",
    setup(build: {
      onResolve: (
        opts: { filter: RegExp },
        cb: () => { path: string; external: boolean }
      ) => void;
    }) {
      build.onResolve({ filter: /^\.\.\/index\.js$/ }, () => ({
        path: `../index${ext}`,
        external: true,
      }));
    },
  };
}

export default defineConfig([
  {
    entry: {
      index: "src/index.ts",
    },
    format: ["esm", "cjs"],
    dts: true,
    clean: false,
    sourcemap: true,
    treeshake: true,
    splitting: false,
    minify: true,
    target: "es2022",
  },
  {
    entry: {
      "react/index": "src/react/index.ts",
    },
    format: ["esm"],
    dts: true,
    clean: false,
    sourcemap: true,
    treeshake: true,
    splitting: false,
    minify: true,
    external: ["react"],
    esbuildPlugins: [externalizeCorePlugin(".js")],
    target: "es2022",
  },
  {
    entry: {
      "react/index": "src/react/index.ts",
    },
    format: ["cjs"],
    dts: true,
    clean: false,
    sourcemap: true,
    treeshake: true,
    splitting: false,
    minify: true,
    external: ["react"],
    esbuildPlugins: [externalizeCorePlugin(".cjs")],
    target: "es2022",
  },
]);
