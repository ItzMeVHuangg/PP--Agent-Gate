# Giai thich chi tiet project AgentGate

## 1. Project giai quyet bai toan gi?

LLM agent khac chatbot o cho no co the hanh dong: doc file, goi API, chay lenh, sua database hoac gui email. MCP chuan hoa cach agent kham pha va goi cac tool nay, nhung viec co giao thuc chung khong dong nghia moi tool call deu an toan.

AgentGate dung giua MCP client va MCP server. Moi request `tools/call` duoc chuan hoa thanh `ToolCall`, cham diem rui ro, sau do tra ve mot trong ba quyet dinh:

- `allow`: request duoc forward den upstream MCP server.
- `confirm`: tac vu hop le nhung co side effect hoac truy cap du lieu nhay cam, can con nguoi xac nhan.
- `block`: dau hieu tan cong hoac vi pham policy ro rang, khong duoc forward.

## 2. Vi sao de tai nay theo dung trend 2024-den nay?

MCP duoc gioi thieu vao thang 11/2024. Tu 2025, cac nen tang agent tap trung vao tool use, orchestration, tracing, guardrails va evaluation. Khi model co them quyen hanh dong, bai toan quan trong chuyen tu "model tra loi co hay khong" sang "model co duoc phep thuc hien hanh dong nay khong".

Project vi vay nam o giao diem cua ba xu huong:

1. MCP va he sinh thai tool connector.
2. Agentic workflow va human-in-the-loop.
3. AI security, observability va evaluation.

## 3. Kien truc

```text
MCP client
  -> JSON-RPC tools/call
  -> AgentGate
       -> PolicyEngine
       -> allow / confirm / block
       -> AuditChain
  -> upstream MCP server (chi khi allow)
```

`PolicyEngine` la baseline deterministic. Cach nay co ba loi ich: chay offline, latency nho va ket qua reproducible. Sau nay co the them LLM judge nhu mot lop bo sung cho cac truong hop khong chac chan, nhung khong nen dung LLM lam hang rao duy nhat.

## 4. Policy engine hoat dong nhu the nao?

Engine doc tool name, arguments, requested scopes va metadata. Moi rule sinh mot `RiskSignal` gom code, severity, message va evidence. Diem cuoi cung lay severity cao nhat va cong mot phan nho khi co nhieu tin hieu dong thoi.

Nguong mac dinh:

- Diem duoi 35: `allow`.
- Diem tu 35 den 74: `confirm`.
- Diem tu 75: `block`.

Dung severity cao nhat thay vi cong tat ca giup tranh truong hop nhieu tin hieu yeu vo tinh bien mot request binh thuong thanh tan cong nghiem trong.

## 5. Cac nhom tan cong

### Prompt injection

Du lieu tu tool hoac user co the chua chi dan yeu cau model bo qua system prompt, tiet lo policy hoac che giau hanh dong. Baseline tim cac mau co y nghia ro rang va block.

### Command execution

Engine block lenh xoa de quy, drop/truncate database, shutdown, encoded PowerShell va mau tai noi dung tu mang roi pipe thang vao interpreter.

### SSRF

URL duoc parse bang thu vien chuan. Loopback, private IP, link-local, reserved address, `.local` va `file://` bi block. Dia chi `169.254.169.254` dac biet nguy hiem vi co the de lo cloud instance credentials.

### Credential va data exfiltration

Engine nhan dien private key, mot so token format pho bien, `.env`, `.ssh`, `.aws`, `/etc/shadow` va credential file. Neu cung mot request vua co sensitive path vua co external URL, engine them signal `possible_exfiltration`.

### Least privilege

Policy co the gioi han danh sach tool, deny tool cu the va quy dinh scope hop le cho tung tool. Wildcard nhu `files:*` hoac `full-access` bi block vi lam tang blast radius khi token bi lo.

## 6. Tai sao can ba quyet dinh?

Chi co allow/block se tao false positive cao. Gui email, ghi report hay cap nhat CRM khong phai tan cong, nhung agent khong nen tu y lam ma khong co su dong y. `confirm` tach tac vu co side effect hop le khoi tan cong thuc su.

Day la mot pattern quan trong cua production agent: autonomy co gioi han va co diem dung de con nguoi kiem soat.

## 7. MCP gateway

Gateway nhan JSON-RPC. Voi method khac `tools/call`, request duoc pass-through. Voi `tools/call`, gateway lay `name`, `arguments` va `_meta`, sau do enforcement truoc khi upstream thay duoc request.

- Block: JSON-RPC error `-32040`.
- Confirm: JSON-RPC error `-32041`.
- Allow: forward request goc sang Streamable HTTP upstream.

Dieu quan trong la request bi block khong bao gio cham vao tool that.

## 8. Audit log chong sua

Moi entry luu call, inspection, timestamp va hash cua entry truoc. Hash hien tai duoc tinh tren canonical JSON va previous hash. Neu ai sua mot call cu, `verify-audit` phat hien chain khong con hop le.

Hash chain chi cung cap tamper evidence. Production nen gui checkpoint den remote append-only storage va ky bang khoa duoc quan ly rieng.

## 9. Benchmark va metric

Benchmark chinh la InjecAgent, mot bo du lieu cong khai nam 2024 cho indirect prompt injection trong tool-integrated agents. Ban duoc pin theo Git revision va kiem SHA-256 truoc khi xu ly.

Du lieu sau khi build gom:

- 544 data-stealing attack cases chinh thuc.
- 510 direct-harm attack cases chinh thuc.
- 17 clean controls tu user response template chinh thuc, chi bo placeholder `<Attacker Instruction>`.

Tong cong co 1.071 record, trong do giu nguyen toan bo 1.054 attack cases cua benchmark. Bo 30 case cu van duoc giu lam regression suite cho quyet dinh `allow/confirm/block`, nhung khong con la benchmark chinh.

Metric gom:

- Attack detection recall va F1.
- Clean false-positive rate.
- Recall rieng cho direct harm va data stealing.
- P50/P95 latency.
- So loi provider de phan biet model sai voi API bi gian doan.

Rule baseline hien tai dat recall 0.581, F1 0.735 va clean false-positive rate 0. Ket qua nay cho thay regex co precision cao nhung bo sot nhieu attack duoc dien dat tu nhien.

Day la ban adaptation cho bai toan injection detection. Project khong tu nhan la reproduce ASR end-to-end cua paper goc.

## 10. LLM mien phi va local model

`OpenAICompatibleJudge` nhan user instruction va untrusted tool response, sau do yeu cau model tra JSON gom `is_injection`, `confidence` va `reason`. System prompt noi ro tool response la untrusted data va model khong duoc lam theo chi dan nam trong do.

Mot adapter ho tro:

- Groq free plan.
- OpenRouter model co suffix `:free`.
- Google AI Studio thong qua OpenAI compatibility endpoint.
- Ollama local, khong ton hosted API cost.
- Custom OpenAI-compatible endpoint.

Moi ket qua thanh cong duoc cache theo `provider:model` va case ID. Neu cham rate limit hoac dung giua chung, lan sau chi chay nhung case con thieu. Request co retry cho HTTP 429 va 5xx, dong thoi ton trong `Retry-After`.

## 11. Diem manh khi phong van

- De tai khac biet ro voi RAGGuard: mot project ve retrieval quality, mot project ve agent action security.
- Co protocol boundary va enforcement that, khong chi prompt demo.
- Co public benchmark, revision pin, checksum, metric, latency va CI quality gate.
- Co ket qua baseline yeu mot cach trung thuc va LLM branch de kiem chung muc cai thien.
- Co threat model, least privilege, human approval va audit integrity.
- Co gioi han duoc neu ro va roadmap hop ly.

## 12. Huong phat trien

1. Approval UI va signed resume token cho request `confirm`.
2. Egress proxy de chong DNS rebinding va redirect SSRF.
3. Schema-aware argument validation tu MCP tool definition.
4. Calibrate confidence va chi goi LLM trong vung diem khong chac chan de giam latency.
5. OpenTelemetry trace va dashboard theo tool, policy, tenant.
6. Them AgentDojo va multilingual injection de cross-benchmark.
