
require("dotenv").config();

const TelegramBot = require("node-telegram-bot-api");
const axios = require("axios");

const bot = new TelegramBot(process.env.TELEGRAM_BOT_TOKEN, {
  polling: true
});

const GOPLUS_API = "https://api.gopluslabs.io/api/v1";

const CHAINS = {
  "1": "Ethereum",
  "56": "BNB Chain",
  "137": "Polygon",
  "42161": "Arbitrum",
  "10": "Optimism",
  "8453": "Base",
  "43114": "Avalanche",
  "250": "Fantom"
};

bot.onText(/\/start/, (msg) => {
  bot.sendMessage(
    msg.chat.id,
    `🛡️ GoPlus Token Security Scanner

Commands:

/scan 1 0xTOKEN_ADDRESS
/scan 56 0xTOKEN_ADDRESS
/scan 8453 0xTOKEN_ADDRESS
/scan solana TOKEN_ADDRESS

Supported: EVM + Solana

Send a command to scan a token.`
  );
});

async function getSecurityData(chain, address) {
  const headers = {
    accept: "application/json",
    Authorization: `Bearer ${process.env.GOPLUS_ACCESS_TOKEN}`
  };

  let url;

  if (chain.toLowerCase() === "solana") {
    url = `${GOPLUS_API}/solana/token_security`;
  } else {
    if (!CHAINS[chain]) {
      throw new Error("Unsupported EVM Chain ID.");
    }

    url = `${GOPLUS_API}/token_security/${chain}`;
  }

  const response = await axios.get(url, {
    headers,
    params: {
      contract_addresses: address
    },
    timeout: 20000
  });

  if (String(response.data.code) !== "1") {
    throw new Error(
      response.data.message || "GoPlus API request failed."
    );
  }

  const result = response.data.result || {};

  const tokenData =
    result[address] ||
    result[address.toLowerCase()] ||
    Object.values(result)[0];

  if (!tokenData) {
    throw new Error("No security data found for this token.");
  }

  return tokenData;
}

function evaluateRisk(data, chain) {
  const risks = [];
  const warnings = [];

  const dangerFields = [
    "is_honeypot",
    "cannot_sell_all",
    "hidden_owner",
    "can_take_back_ownership",
    "owner_change_balance",
    "is_blacklisted"
  ];

  const warningFields = [
    "is_mintable",
    "transfer_pausable",
    "is_proxy",
    "is_anti_whale"
  ];

  for (const field of dangerFields) {
    if (data[field] === "1" || data[field] === true) {
      risks.push(field);
    }
  }

  for (const field of warningFields) {
    if (data[field] === "1" || data[field] === true) {
      warnings.push(field);
    }
  }

  if (data.cannot_buy === "1") {
    risks.push("cannot_buy");
  }

  if (data.is_open_source === "0") {
    warnings.push("unverified_source");
  }

  if (data.mint_authority) {
    warnings.push("mint_authority_present");
  }

  if (data.freeze_authority) {
    warnings.push("freeze_authority_present");
  }

  const taxFields = ["buy_tax", "sell_tax", "transfer_tax"];

  for (const field of taxFields) {
    const value = Number(data[field]);

    if (Number.isFinite(value) && value > 0.10) {
      risks.push(`${field}: ${value}`);
    } else if (Number.isFinite(value) && value > 0.05) {
      warnings.push(`${field}: ${value}`);
    }
  }

  let status = "🟢 NO FLAGGED RISKS";

  if (risks.length > 0) {
    status = "🔴 HIGH RISK";
  } else if (warnings.length > 0) {
    status = "🟠 WARNING";
  }

  return { status, risks, warnings };
}

function makeReport(data, chain, address) {
  const { status, risks, warnings } =
    evaluateRisk(data, chain);

  const network =
    chain.toLowerCase() === "solana"
      ? "Solana"
      : CHAINS[chain];

  const lines = [
    "🛡️ GOPLUS SECURITY REPORT",
    "",
    `Network: ${network}`,
    `Token: ${address}`,
    "",
    `Result: ${status}`,
    "",
    "📋 SECURITY INFORMATION",
    `Open Source: ${data.is_open_source ?? "N/A"}`,
    `Proxy: ${data.is_proxy ?? "N/A"}`,
    `Honeypot: ${data.is_honeypot ?? "N/A"}`,
    `Mintable: ${data.is_mintable ?? "N/A"}`,
    `Blacklist: ${data.is_blacklisted ?? "N/A"}`,
    `Buy Tax: ${data.buy_tax ?? "N/A"}`,
    `Sell Tax: ${data.sell_tax ?? "N/A"}`,
    `Holder Count: ${data.holder_count ?? "N/A"}`,
    "",
    "🚨 HIGH-RISK FLAGS",
    ...(risks.length ? risks.map(x => `• ${x}`) : ["None detected"]),
    "",
    "⚠️ WARNINGS",
    ...(warnings.length ? warnings.map(x => `• ${x}`) : ["None detected"]),
    "",
    "Note: API results are not a guarantee of safety.",
    "Always perform independent research."
  ];

  return lines.join("\n");
}

bot.onText(
  /\/scan\s+(\S+)\s+(\S+)/i,
  async (msg, match) => {
    const chatId = msg.chat.id;
    const chain = match[1];
    const address = match[2];

    try {
      if (chain.toLowerCase() === "solana") {
        if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(address)) {
          throw new Error("Invalid Solana token address format.");
        }
      } else {
        if (!CHAINS[chain]) {
          throw new Error("Unsupported Chain ID.");
        }

        if (!/^0x[a-fA-F0-9]{40}$/.test(address)) {
          throw new Error("Invalid EVM contract address.");
        }
      }

      await bot.sendMessage(chatId, "🔍 Scanning token security...");

      const data = await getSecurityData(chain, address);
      const report = makeReport(data, chain, address);

      await bot.sendMessage(chatId, report);
    } catch (error) {
      console.error(error.response?.data || error.message);

      await bot.sendMessage(
        chatId,
        `❌ Scan failed: ${error.message}`
      );
    }
  }
);

bot.on("polling_error", (error) => {
  console.error("Telegram polling error:", error.message);
});

console.log("🛡️ GoPlus Security Scanner Bot is running.");
