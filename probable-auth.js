import 'dotenv/config'
import axios from 'axios'
import { createWalletClient, createPublicClient, http } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import { bsc } from 'viem/chains'

const CHAIN_ID = Number(process.env.CHAIN_ID)
const RPC_URL = process.env.RPC_URL
const PRIVATE_KEY = process.env.PRIVATE_KEY
const EOA_ADDRESS = process.env.EOA_ADDRESS?.toLowerCase()

const DOMAIN_NAME = process.env.PROB_DOMAIN_NAME || 'CLOB Auth'
const DOMAIN_VERSION = process.env.PROB_DOMAIN_VERSION || '1'
const NONCE_HEADER_FORMAT = process.env.PROB_NONCE_HEADER_FORMAT || 'dec'

if (!CHAIN_ID || !PRIVATE_KEY || !EOA_ADDRESS) {
  throw new Error('Missing CHAIN_ID / PRIVATE_KEY / EOA_ADDRESS')
}

if (CHAIN_ID !== bsc.id) {
  throw new Error(`Unsupported CHAIN_ID for this script: ${CHAIN_ID}`)
}

const BASE_URL = 'https://api.probable.markets'

const account = privateKeyToAccount(PRIVATE_KEY)
if (account.address.toLowerCase() !== EOA_ADDRESS) {
  throw new Error('EOA_ADDRESS does not match PRIVATE_KEY')
}

const walletClient = createWalletClient({
  account,
  chain: bsc,
  transport: http(RPC_URL)
})

const publicClient = createPublicClient({
  chain: bsc,
  transport: http(RPC_URL)
})

async function getNonce() {
  const res = await axios.get(
    `${BASE_URL}/public/api/v1/auth/nonce`,
    { headers: { prob_address: account.address } }
  )
  const raw = String(res.data.nonce)
  const hex = raw.startsWith('0x') ? raw : `0x${raw}`
  const nonceBigInt = BigInt(hex)
  const nonceDecimal = nonceBigInt.toString()

  return { raw, hex, nonceBigInt, nonceDecimal }
}

function resolveNonceHeader({ raw, hex, nonceDecimal }) {
  if (NONCE_HEADER_FORMAT === 'raw') return raw
  if (NONCE_HEADER_FORMAT === 'hex') return hex
  if (NONCE_HEADER_FORMAT === 'dec') return nonceDecimal
  throw new Error(`Unknown PROB_NONCE_HEADER_FORMAT: ${NONCE_HEADER_FORMAT}`)
}

async function generateApiKey() {
  const { raw, hex, nonceBigInt, nonceDecimal } = await getNonce()
  const timestamp = Math.floor(Date.now() / 1000)
  const timestampBigInt = BigInt(timestamp)
  const nonceHeader = resolveNonceHeader({ raw, hex, nonceDecimal })

  const typedData = {
    domain: {
      name: DOMAIN_NAME,
      version: DOMAIN_VERSION,
      chainId: CHAIN_ID
    },
    types: {
      ClobAuth: [
        { name: 'address', type: 'address' },
        { name: 'timestamp', type: 'uint256' },
        { name: 'nonce', type: 'uint256' }
      ]
    },
    primaryType: 'ClobAuth',
    message: {
      address: account.address,
      timestamp: timestampBigInt,
      nonce: nonceBigInt
    }
  }

  console.log(
    'Typed Data:',
    JSON.stringify(
      typedData,
      (key, value) => (typeof value === 'bigint' ? value.toString() : value),
      2
    )
  )

  const signature = await walletClient.signTypedData(typedData)
  const isValid = await publicClient.verifyTypedData({
    ...typedData,
    address: account.address,
    signature
  })

  if (!isValid) {
    throw new Error('Signature invalid locally, check typedData')
  }

  const res = await axios.post(
    `${BASE_URL}/public/api/v1/auth/api-key/${CHAIN_ID}`,
    {},
    {
      headers: {
        prob_address: account.address,
        prob_signature: signature,
        prob_timestamp: String(timestamp),
        prob_nonce: nonceHeader
      }
    }
  )

  console.log('API Key generated:', res.data)
}

generateApiKey().catch(err => {
  console.error('Generate API Key failed')
  if (err.response) {
    console.error(err.response.data)
  } else {
    console.error(err)
  }
})
