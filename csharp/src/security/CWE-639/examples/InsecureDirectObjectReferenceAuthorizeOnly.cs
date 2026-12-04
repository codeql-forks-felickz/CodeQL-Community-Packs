public class RecordsController : Controller
{
    private readonly RecordStore store;
    private readonly IAuthorizationService authorization;

    [Authorize]
    [HttpDelete("{id}")]
    public IActionResult Delete(int id)
    {
        var record = store.Find(id);
        store.Delete(record); // BAD: any authenticated user can delete the record
        return NoContent();
    }

    [Authorize]
    [HttpDelete("authorized/{id}")]
    public async Task<IActionResult> DeleteAuthorized(int id)
    {
        var record = store.Find(id);
        var result = await authorization.AuthorizeAsync(User, record, "ModifyRecord");
        if (!result.Succeeded)
            return Forbid();
        store.Delete(record); // GOOD: the policy authorizes access to this record
        return NoContent();
    }
}
