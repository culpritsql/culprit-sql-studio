use crate::activity::reads::held::fixture::details;
use crate::activity::reads::held::memory::fixture::context;
use crate::row::NativeRow;

pub fn replies(row: Option<NativeRow>, enrich: bool) -> Vec<crate::session::ReadResult<Vec<NativeRow>>> {
    let mut replies = vec![Ok(vec![context()]), Ok(vec![row.unwrap_or_else(context)])];
    if enrich {
        replies.extend([
            Ok(vec![details(42, "SELECT * FROM dbo.orders WHERE id=42")]),
            Ok(vec![crate::request_work::compiler::reads::fixture::row()]),
        ]);
    }
    replies.push(Ok(vec![context()]));
    replies
}
