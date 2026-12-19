---
layout: default
title: Ethernaut 解題紀錄
---

# Ethernaut 解題紀錄

[Ethernaut](https://ethernaut.openzeppelin.com/) 是 OpenZeppelin 推出的智能合約安全闖關遊戲，每一關是一個有漏洞的 Solidity 合約，目標是把它「攻破」。以下是我挑選的四道較高難度關卡的解題紀錄，各自涵蓋一種不同的漏洞類型。

## 關卡列表

### [Preservation](preservation.html)
**考點：storage 佈局與 delegatecall**
利用 `delegatecall`「借程式碼、用自己 storage」的特性，加上兩份合約 slot 佈局不一致的錯位，兩步奪取合約的 `owner`。

### [Gatekeeper One](gatekeeper-one.html)
**考點：gas 控制與位元／型別轉換**
突破三道關卡：用中間合約製造 `msg.sender != tx.origin`、用迴圈暴力湊 `gasleft() % 8191 == 0`、用位元遮罩構造符合格式的鑰匙。

### [Switch](switch.html)
**考點：calldata 與 ABI 編碼**
手動構造 calldata，利用「守衛讀固定位置、執行者跟 offset 指標走」的落差，讓檢查看到的和實際執行的不是同一段。

### [Impersonator](impersonator.html)
**考點：ECDSA 簽章延展性**
同一個簽名有兩種合法寫法，利用延展性變體繞過防重放機制，把 controller 改成 `address(0)`，讓任何人都能開鎖。

---

<p style="color:#888;font-size:0.9em;">本站為個人學習紀錄，所有攻擊程式碼僅用於 OpenZeppelin 官方教學環境。</p>
