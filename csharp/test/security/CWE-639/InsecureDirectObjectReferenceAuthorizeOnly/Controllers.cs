using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.ServiceModel;

namespace QueryFixtures
{
    public class Record
    {
        public int Id;
        public string Owner;
    }

    public class RecordStore
    {
        public Record Find(int id) => null;
        public List<Record> All() => null;
        public void Update(Record record) { }
        public void Remove(Record record) { }
    }

    [Route("records")]
    public class RecordsController : Controller
    {
        private readonly RecordStore store = new RecordStore();
        private readonly IAuthorizationService authorization;

        [Authorize]
        [HttpPut]
        public IActionResult Replace(int id) // BAD: authentication alone does not authorize the record
        {
            store.Update(store.Find(id));
            return Ok();
        }

        [Authorize(AuthenticationSchemes = "Bearer")]
        [HttpPatch]
        public IActionResult ChangeRecord(int recordId) // BAD: a scheme does not restrict authorization
        {
            store.Update(store.Find(recordId));
            return Ok();
        }

        [Authorize]
        [HttpDelete]
        public IActionResult Delete(int record_ID) // BAD: underscore ID parameters are recognized
        {
            store.Remove(store.Find(record_ID));
            return Ok();
        }

        [Authorize]
        public IActionResult RemoveById(int id) // BAD: the action name indicates a state change
        {
            store.Remove(store.Find(id));
            return Ok();
        }

        [Authorize]
        [HttpDelete]
        public IActionResult DeleteOwned(int id) // GOOD: the current principal is checked
        {
            var record = store.Find(id);
            if (record.Owner != User.Identity.Name)
                return Forbid();
            store.Remove(record);
            return Ok();
        }

        [Authorize]
        [HttpDelete]
        public IActionResult DeleteWithHelper(int id) // GOOD: the check is in a called helper
        {
            if (!CanChange(id))
                return Forbid();
            store.Remove(store.Find(id));
            return Ok();
        }

        private bool CanChange(int id) => store.Find(id).Owner == User.Identity.Name;

        [Authorize]
        [HttpDelete]
        public IActionResult DeleteWithLambda(int id) // GOOD: the check is inside a lambda
        {
            var record = store.All().Find(item => item.Id == id && item.Owner == User.Identity.Name);
            if (record == null)
                return Forbid();
            store.Remove(record);
            return Ok();
        }

        [Authorize]
        [HttpDelete]
        public async Task<IActionResult> DeleteWithPolicy(int id) // GOOD: resource authorization
        {
            var record = store.Find(id);
            if (!(await authorization.AuthorizeAsync(User, record, "RecordOwner")).Succeeded)
                return Forbid();
            store.Remove(record);
            return Ok();
        }

        [Authorize(Roles = "Administrator")]
        [HttpDelete]
        public IActionResult DeleteAsAdmin(int id) // GOOD: the attribute restricts the role
        {
            store.Remove(store.Find(id));
            return Ok();
        }

        [Authorize("RecordOwner")]
        [HttpDelete]
        public IActionResult DeleteWithNamedPolicy(int id) // GOOD: constructor policy
        {
            store.Remove(store.Find(id));
            return Ok();
        }

        [Authorize(Policy = "RecordOwner")]
        [HttpDelete]
        public IActionResult DeleteWithPropertyPolicy(int id) // GOOD: named policy
        {
            store.Remove(store.Find(id));
            return Ok();
        }

        [Authorize]
        [AllowAnonymous]
        [HttpDelete]
        public IActionResult DeleteAnonymously(int id) // GOOD for this query: anonymous access
        {
            store.Remove(store.Find(id));
            return Ok();
        }

        [Authorize]
        [HttpGet]
        public IActionResult Get(int id) // GOOD: read-only action
        {
            store.Find(id);
            return Ok();
        }

        [HttpDelete]
        public IActionResult DeleteWithoutAttribute(int id) // GOOD for this query: no Authorize attribute
        {
            store.Remove(store.Find(id));
            return Ok();
        }

        [Authorize]
        [HttpDelete]
        public IActionResult DeleteByKey(int key) // GOOD for this query: not an ID-named parameter
        {
            store.Remove(store.Find(key));
            return Ok();
        }
    }

    [Authorize]
    public abstract class SecuredController : Controller { }

    [Route("inherited")]
    public class InheritedController : SecuredController
    {
        private readonly RecordStore store = new RecordStore();

        [HttpDelete]
        public IActionResult RemoveRecord(int id) // BAD: inherited authentication-only attribute
        {
            store.Remove(store.Find(id));
            return Ok();
        }
    }

    [Authorize(Roles = "Administrator")]
    [Route("admin")]
    public class AdminController : Controller
    {
        private readonly RecordStore store = new RecordStore();

        [Authorize]
        [HttpDelete]
        public IActionResult Delete(int id) // GOOD: controller role remains restrictive
        {
            store.Remove(store.Find(id));
            return Ok();
        }
    }

    [ServiceContract]
    public interface IRecordService
    {
        [OperationContract]
        void DeleteRecord(int id);
    }

    public class RecordService : IRecordService
    {
        private readonly RecordStore store = new RecordStore();

        [Authorize]
        public void DeleteRecord(int id) // BAD: WCF operation with authentication only
        {
            store.Remove(store.Find(id));
        }
    }

    [ServiceContract]
    public interface IInterfaceOnlyService
    {
        [OperationContract]
        [Authorize]
        void DeleteRecord(int id);
    }

    public class InterfaceOnlyService : IInterfaceOnlyService
    {
        private readonly RecordStore store = new RecordStore();

        public void DeleteRecord(int id) // GOOD for this query: the interface attribute is not enforced
        {
            store.Remove(store.Find(id));
        }
    }

    public interface INotAService
    {
        [OperationContract]
        void DeleteRecord(int id);
    }

    public class NotAService : INotAService
    {
        private readonly RecordStore store = new RecordStore();

        [Authorize]
        public void DeleteRecord(int id) // GOOD: the interface is not a service contract
        {
            store.Remove(store.Find(id));
        }
    }
}
