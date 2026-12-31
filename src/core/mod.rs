//! 与界面无关的纯逻辑：校验、参数构造、输出解析与格式化。
//! 对应原 Electron 版 `lib/core.js`，供主进程命令与单元测试共用。

pub mod args;
pub mod format;
pub mod net;
pub mod packet;
pub mod parse;
pub mod report;
pub mod transfer_proto;
pub mod validate;

pub use args::*;
pub use format::*;
pub use net::*;
pub use packet::*;
pub use parse::*;
pub use report::*;
pub use transfer_proto::*;
pub use validate::*;
