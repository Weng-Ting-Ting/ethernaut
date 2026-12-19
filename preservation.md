---
layout: default
title: Ethernaut Preservation 解題紀錄
---

# Ethernaut Preservation 解題紀錄

> OpenZeppelin Ethernaut · Level 17 · 題目連結：[Ethernaut Preservation](https://ethernaut.openzeppelin.com/level/17)

目標合約 Preservation 把「設定時間」的功能外包給外部的 library 合約，透過 `delegatecall` 借用 library 的程式碼來執行。破關目標是：**把這個合約的擁有者 `owner` 改成自己。**

---

## 1. 題目說明

```solidity
contract Preservation {
    address public timeZone1Library;   // slot 0
    address public timeZone2Library;   // slot 1
    address public owner;              // slot 2  ← 目標
    uint256 storedTime;                // slot 3
    bytes4 constant setTimeSignature = bytes4(keccak256("setTime(uint256)"));

    constructor(address _timeZone1LibraryAddress, address _timeZone2LibraryAddress) {
        timeZone1Library = _timeZone1LibraryAddress;
        timeZone2Library = _timeZone2LibraryAddress;
        owner = msg.sender;
    }

    function setFirstTime(uint256 _timeStamp) public {
        timeZone1Library.delegatecall(abi.encodePacked(setTimeSignature, _timeStamp));
    }

    function setSecondTime(uint256 _timeStamp) public {
        timeZone2Library.delegatecall(abi.encodePacked(setTimeSignature, _timeStamp));
    }
}

contract LibraryContract {
    uint256 storedTime;                // slot 0

    function setTime(uint256 _time) public {
        storedTime = _time;
    }
}
```

---

## 2. 預備知識

### storage 與 slot

每個智能合約都有一塊存放資料的地方，稱為 storage。storage 被切成一格一格，每一格稱為一個 slot，依序編號 slot 0、slot 1、slot 2……，用來存放合約裡的各個變數。

> **關鍵觀念：** EVM 執行時不認變數的名稱，只認 slot 編號。變數名稱只是寫給人看的標籤，真正讀寫資料時，看的是「第幾號 slot」。

### delegatecall

`delegatecall` 會**借用另一個合約的程式碼，但在呼叫者自己的 storage 上執行**。也就是「程式碼來自對方，資料卻寫進自己這邊」。這個特性正是本關漏洞的根源。

---

## 3. 代碼解說

### Preservation（目標合約）

它自己不寫設定時間的邏輯，而是存了兩個 library 的位址（`timeZone1Library`、`timeZone2Library`），需要時用 `delegatecall` 去借 library 的 `setTime` 來跑。`owner` 在 slot 2，是我們要奪取的目標。

### LibraryContract（被外包的工具合約）

整個合約只有一個狀態變數 `storedTime`（位於 library 的 slot 0）和一個函式 `setTime`，作用就是把傳入的值寫進 `storedTime`。它本身沒有任何漏洞，只是被 Preservation 以錯誤的方式使用，才成為攻擊的跳板。

### 合約互動

外部呼叫 `setFirstTime(x)` 時，Preservation 會對 `timeZone1Library` 做 `delegatecall`，執行 library 的 `setTime(x)`。注意 Preservation 並沒有檢查呼叫者身分，而且也沒有接收或檢查 `delegatecall` 的回傳值。

---

## 4. 漏洞分析

漏洞來自兩份合約的 **storage 佈局不一致**。同樣叫 `storedTime`，在 library 裡是 slot 0，但在 Preservation 裡，slot 0 放的是 `timeZone1Library`。

| slot | LibraryContract 以為 | Preservation 實際 |
|------|---------------------|-------------------|
| **slot 0** | storedTime（時間） | **timeZone1Library（地址）** |
| slot 1 | — | timeZone2Library |
| slot 2 | — | **owner（目標）** |
| slot 3 | — | storedTime |

當 Preservation 用 `delegatecall` 借 library 的 `setTime` 來跑，`setTime` 要寫的「slot 0」是在 Preservation 的 storage 上執行，於是打到 Preservation 的 slot 0 ——也就是 `timeZone1Library`。library 以為自己在改時間，實際上改掉的是 Preservation 的 library 指標。這讓攻擊者得以控制「下一次 `delegatecall` 要去哪裡借程式碼」。

---

## 5. 攻擊合約

攻擊合約的設計要點：前面補兩個 `address` 佔位變數，把 `owner` 擠到 slot 2，和 Preservation 的 `owner` 對齊；函式則要和 library 的 `setTime(uint256)` 簽名完全一致，`delegatecall` 才接得上。

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract PreservationAttack {
    address public slot0;   // slot 0（佔位）
    address public slot1;   // slot 1（佔位）
    address public owner;   // slot 2 ← 對齊 Preservation 的 owner

    function setTime(uint256) public {
        owner = tx.origin;  // 被借去執行時，寫 Preservation 的 slot 2
    }
}
```

> **為什麼用 tx.origin 而不是 msg.sender：** `tx.origin` 永遠是最初發起交易的錢包；`msg.sender` 是直接呼叫的上一棒。若透過中間合約觸發攻擊，用 `msg.sender` 會把 owner 設成中間合約。用 `tx.origin` 可確保 owner 一定是自己的錢包。

---

## 6. 解題思路

### 三個底層觀念

在拆解攻擊步驟前，先釐清三個關鍵觀念，整個攻擊都建立在它們之上。

**觀念一：EVM 只認 slot 編號，不認變數名稱。** 合約的資料存在 storage，storage 被切成一格一格的 slot（slot 0、slot 1…）。變數名稱只是寫給人看的標籤，編譯後就消失了；EVM 執行時，所有讀寫都是講「動第幾號 slot」。

**觀念二：`delegatecall` 借別人的程式碼，卻跑在自己的 storage 上。** 程式碼來自被呼叫的合約，但它讀寫的 storage 是呼叫者的。於是借來的程式碼說「寫 slot N」，打到的是**呼叫者的 slot N**（編號對編號）。

**觀念三：漏洞的根源是兩份合約的 slot 佈局不一致。** 同樣叫 `storedTime`，在 library 裡是 slot 0（它唯一的變數），但在 Preservation 裡 slot 0 放的是 `timeZone1Library`。slot 編號是「相對於各自合約」計算的，所以同名變數在不同合約可能落在不同 slot。

### 兩個容易誤解的前提

**`delegatecall` 寫在 Preservation 裡，不是攻擊合約裡。** 攻擊合約只提供一個「被借去執行時會寫 slot 2」的 `setTime`，本身不做 `delegatecall`。我用錢包做的只是**普通呼叫** `setFirstTime`；`delegatecall` 是 Preservation 內部自己去做的，而且它永遠 `delegatecall` 到 `timeZone1Library` 存的地址——我不能直接指定它去哪，只能設法**改掉那個被存起來的地址**。

**我能呼叫 `setFirstTime`，是因為它是 `public`。** 合約的 `public` 函式對任何人開放，`setFirstTime` 又沒有檢查呼叫者身分，所以不需要任何權限就能呼叫。

**因果順序是「先執行我的程式碼，才取得控制權」。** 「拿到 owner」本身就是一次「寫入 slot 2」的動作，必須由某段程式碼去執行。所以我得先讓 Preservation 去執行我的程式碼，執行的結果才讓 owner 變成我——執行在前，奪權在後。

### 整體策略

攻擊分兩步，都用同一個入口 `setFirstTime`、同一個機制（`delegatecall` 寫到 Preservation 的 storage）。差別在於：第一步把 `timeZone1Library` 換成攻擊合約後，第二步 `delegatecall` 借到的程式碼就不同了，寫入的 slot 也從 0 變成 2。

### 第一步：把攻擊合約地址存進目標合約

先部署攻擊合約並取得其地址。用錢包呼叫 `setFirstTime`，在**參數**放入攻擊合約的地址（注意：地址是當成參數傳進去的，不是填進 `delegatecall`）。此時 `timeZone1Library` 仍指向原本的 library，Preservation 便 `delegatecall` 去執行**原本 library** 的 `setTime`。

library 的 `setTime` 做的是「寫 slot 0」——它以為是寫自己的 `storedTime`；但因為 `delegatecall` 跑在 Preservation 的 storage 上，這個寫入實際落在 **Preservation 的 slot 0**，也就是 `timeZone1Library`。於是我傳進去、原本該被當成「時間戳」的參數，變成了「新的 library 地址」。

這一步打到 slot 0 是**巧合**——因為 library 的 `storedTime` 剛好在 slot 0。

```
錢包呼叫 setFirstTime(攻擊地址)
  → Preservation delegatecall 原本 library
  → library setTime 執行「寫 slot 0」
  → 落在 Preservation 的 slot 0 = timeZone1Library
  → timeZone1Library 被改成攻擊合約地址
```

### 第二步：改掉目標合約的 owner

再呼叫一次 `setFirstTime`，參數可隨便填，因為攻擊合約的 `setTime` 雖有宣告參數，內部卻完全沒用到它。此時 `timeZone1Library` 已指向攻擊合約，Preservation 便 `delegatecall` 去執行**攻擊合約**的 `setTime`，內容是 `owner = tx.origin`（寫 slot 2）。同樣因為 `delegatecall`，這個寫入落在 Preservation 的 slot 2 ——也就是它的 `owner`。

這一步打到 slot 2 則是**刻意設計**的——攻擊合約前面放兩個 `address` 佔位變數，把 `owner` 擠到 slot 2，和 Preservation 的 `owner` 對齊。

```
錢包再呼叫 setFirstTime(隨意)
  → Preservation delegatecall 攻擊合約（第一步換好的）
  → 攻擊 setTime 執行「寫 slot 2」
  → 落在 Preservation 的 slot 2 = owner
  → owner 被改成 tx.origin（自己）
```

執行完畢，owner 變成發起交易的錢包，奪權成功。

---

## 7. 解題方法

1. 在 Ethernaut 的 Preservation 關卡頁面按 **Get new instance**，用 MetaMask 簽名取得題目合約。
2. 在 Remix 部署 `PreservationAttack`（Injected Provider 連到同一條測試網、同一個帳戶），複製部署後的合約地址。
3. 第一次呼叫，把 library 指標換成攻擊合約：
   ```javascript
   await contract.setFirstTime("攻擊合約地址")
   ```
4. 第二次呼叫，改掉 owner（參數隨意）：
   ```javascript
   await contract.setFirstTime("0x0000000000000000000000000000000000000000")
   ```
5. 驗證：
   ```javascript
   await contract.owner()
   ```
   回傳自己的錢包地址即成功。
6. 按 **Submit instance** 破關。

> **檢查清單：** 攻擊合約的三個佔位變數都要是 `address`（slot 才對齊）；`setTime` 簽名須為 `setTime(uint256)`；Remix 與 Ethernaut 連同一條測試網與同一帳戶；兩次呼叫之間不要重新 Get instance。
