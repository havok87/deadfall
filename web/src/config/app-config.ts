import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "DEADFALL",
  version: packageJson.version,
  copyright: `© ${currentYear}, DEADFALL.`,
  meta: {
    title: "DEADFALL — Autonomous Penetration Testing Console",
    description: "Console for the LLM-driven autonomous penetration testing system",
  },
};
