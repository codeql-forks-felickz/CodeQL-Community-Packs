using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using CoreWCF;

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
        [HttpPut]
        public IActionResult ReplaceAnonymously(int id) // GOOD for this query: anonymous access
        {
            store.Update(store.Find(id));
            return Ok();
        }

        [Authorize]
        [HttpGet]
        public IActionResult Get(int id) // GOOD: read-only action
        {
            store.Find(id);
            return Ok();
        }

        [HttpPut]
        public IActionResult ReplaceWithoutAttribute(int id) // GOOD for this query: no Authorize attribute
        {
            store.Update(store.Find(id));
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

    public class AuthorStore
    {
        public Record Find(int id) => null;
        public void Update(Record record) { }
    }

    public class AuthorRecord
    {
        public int Id;
    }

    public class AuthService
    {
        public bool CanModify(int id) => true;
    }

    public class Authorizer
    {
        public bool CanModify(int id) => true;
    }

    public class AuthorMetadataAttribute : System.Attribute { }

    [Route("books")]
    public class BookController : Controller
    {
        private readonly AuthorStore authors = new AuthorStore();
        private readonly AuthorRecord author = new AuthorRecord();
        private readonly RecordStore records = new RecordStore();
        private readonly AuthService auth = new AuthService();
        private readonly Authorizer authorizer = new Authorizer();

        [Authorize]
        [HttpPut]
        public void ReplaceAuthor(int id) // BAD: AuthorStore is not an authorization service
        {
            authors.Update(authors.Find(id));
        }

        [Authorize]
        [HttpPut]
        public void ReplaceAuthorRecord(int id) // BAD: accessing an AuthorRecord is not an authorization check
        {
            author.Id = id;
        }

        [Authorize]
        [AuthorMetadata]
        [HttpPut]
        public void ReplaceWithAuthorMetadata(int id) // BAD: author metadata does not restrict access
        {
            records.Update(records.Find(id));
        }

        [Authorize]
        [HttpPut]
        public void ReplaceExpression(int id) => records.Update(records.Find(id)); // BAD: expression body

        [Authorize]
        [HttpPut]
        public void ReplaceExpressionWithCheck(int id) => ReplaceChecked(id); // GOOD: the helper checks the principal

        private void ReplaceChecked(int id)
        {
            var record = records.Find(id);
            if (record.Owner == User.Identity.Name)
                records.Update(record);
        }

        [Authorize]
        [HttpPut]
        public void ReplaceWithAuthService(int id) // GOOD: an authentication-related service is consulted
        {
            if (auth.CanModify(id))
                records.Update(records.Find(id));
        }

        [Authorize]
        [HttpPut]
        public void ReplaceWithAuthorizer(int id) // GOOD: an authorization-related service is consulted
        {
            if (authorizer.CanModify(id))
                records.Update(records.Find(id));
        }

        [Authorize]
        [HttpPut]
        public void ReplaceEmpty(int id) { } // GOOD: empty action
    }

    [ServiceContract]
    public interface IExpressionService
    {
        [OperationContract]
        void UpdateRecord(int id);
    }

    public class ExpressionService : IExpressionService
    {
        private readonly RecordStore store = new RecordStore();

        [Authorize]
        public void UpdateRecord(int id) => store.Update(store.Find(id)); // BAD: expression-bodied WCF operation
    }

    public class JWTAuthService
    {
        public bool CanModify(int id) => true;
    }

    [Route("api")]
    public class ApiController : Controller
    {
        private readonly JWTAuthService auth = new JWTAuthService();
        private readonly RecordStore records = new RecordStore();

        [Authorize]
        [HttpPut]
        public void ReplaceWithJwtAuth(int id) // GOOD: an acronym-prefixed authentication service is consulted
        {
            if (auth.CanModify(id))
                records.Update(records.Find(id));
        }
    }

    [Route("policies")]
    public class PolicyController : Controller
    {
        private const string EmptyPolicy = "";
        private readonly RecordStore records = new RecordStore();

        [Authorize(Policy = "")]
        [HttpPut]
        public void ReplaceEmptyPolicy(int id) => records.Update(records.Find(id)); // BAD: default policy

        [Authorize(Policy = " \t ")]
        [HttpPut]
        public void ReplaceWhitespacePolicy(int id) => records.Update(records.Find(id)); // BAD: default policy

        [Authorize(Policy = null)]
        [HttpPut]
        public void ReplaceNullPolicy(int id) => records.Update(records.Find(id)); // BAD: default policy

        [Authorize("")]
        [HttpPut]
        public void ReplaceEmptyConstructorPolicy(int id) => records.Update(records.Find(id)); // BAD: default policy

        [Authorize(null)]
        [HttpPut]
        public void ReplaceNullConstructorPolicy(int id) => records.Update(records.Find(id)); // BAD: default policy

        [Authorize(policy: "")]
        [HttpPut]
        public void ReplaceNamedEmptyPolicy(int id) => records.Update(records.Find(id)); // BAD: default policy

        [Authorize(EmptyPolicy)]
        [HttpPut]
        public void ReplaceConstantEmptyPolicy(int id) => records.Update(records.Find(id)); // BAD: default policy

        [Authorize("RecordOwner", Policy = "")]
        [HttpPut]
        public void ReplaceOverriddenPolicy(int id) => records.Update(records.Find(id)); // BAD: property overrides constructor

        [Authorize("", Policy = "RecordOwner")]
        [HttpPut]
        public void ReplaceWithPropertyOverride(int id) => records.Update(records.Find(id)); // GOOD: the property restricts access

        [Authorize(policy: "RecordOwner")]
        [HttpPut]
        public void ReplaceWithNamedPolicy(int id) => records.Update(records.Find(id)); // GOOD: the constructor restricts access
    }

    [ServiceContract]
    public interface ICoreService
    {
        [OperationContract]
        void UpdateIgnoredAnonymous(int id);

        [OperationContract]
        void UpdateWithMvcAttribute(int id);

        [OperationContract]
        void UpdateWithContext(int id);
    }

    public class CoreService : ICoreService
    {
        private readonly RecordStore store = new RecordStore();

        [Authorize]
        [AllowAnonymous]
        public void UpdateIgnoredAnonymous(int id) => store.Update(store.Find(id)); // BAD: CoreWCF ignores AllowAnonymous

        [System.Web.Mvc.Authorize]
        public void UpdateWithMvcAttribute(int id) => store.Update(store.Find(id)); // GOOD for this query: MVC authorization is not enforced

        [Authorize]
        public void UpdateWithContext(int id) // GOOD: the CoreWCF security context is consulted
        {
            if (OperationContext.Current != null)
                store.Update(store.Find(id));
        }
    }

    [System.ServiceModel.ServiceContract]
    public interface ILegacyService
    {
        [System.ServiceModel.OperationContract]
        void UpdateRecord(int id);
    }

    public class ClassicService : ILegacyService
    {
        private readonly RecordStore store = new RecordStore();

        [Authorize]
        public void UpdateRecord(int id) => store.Update(store.Find(id)); // GOOD for this query: classic WCF does not enforce ASP.NET authorization
    }

    public class CompatibleService : ILegacyService
    {
        private readonly RecordStore store = new RecordStore();

        [Authorize]
        public void UpdateRecord(int id) => store.Update(store.Find(id)); // BAD: legacy contract hosted by CoreWCF
    }

    public class CompatibleTypeService : ILegacyService
    {
        private readonly RecordStore store = new RecordStore();

        [Authorize]
        public void UpdateRecord(int id) => store.Update(store.Find(id)); // BAD: legacy contract registered with typeof
    }

    public static class CoreServiceConfiguration
    {
        public static void Configure(CoreWCF.Configuration.IServiceBuilder builder)
        {
            builder.AddService<CompatibleService>();
            builder.AddService(typeof(CompatibleTypeService));
        }
    }

    [Route("unicode-policy")]
    public class UnicodePolicyController : Controller
    {
        private readonly RecordStore records = new RecordStore();

        [Authorize(Policy = "\u00a0\u0085")]
        [HttpPut]
        public void ReplaceUnicodeWhitespace(int id) => records.Update(records.Find(id)); // BAD: default policy
    }

    [ServiceContract]
    public interface IInheritedCoreService
    {
        [OperationContract]
        void UpdateRecord(int id);
    }

    [Authorize]
    public abstract class CoreServiceBase
    {
        [Authorize]
        public virtual void UpdateRecord(int id) { }
    }

    public class InheritedCoreService : CoreServiceBase, IInheritedCoreService
    {
        private readonly RecordStore store = new RecordStore();

        public override void UpdateRecord(int id) => store.Update(store.Find(id)); // GOOD for this query: CoreWCF does not inherit these attributes
    }

    [Route("roles")]
    public class RolesController : Controller
    {
        private readonly RecordStore records = new RecordStore();

        [Authorize(Roles = null)]
        [HttpPut]
        public void ReplaceNullRoles(int id) => records.Update(records.Find(id)); // BAD: null adds no role restriction

        [Authorize(Roles = "")]
        [HttpPut]
        public void ReplaceEmptyRoles(int id) => records.Update(records.Find(id)); // GOOD for this query: ASP.NET Core rejects an empty role list

        [Authorize(Roles = null, Policy = "Owners")]
        [HttpPut]
        public void ReplaceNullRolesWithPolicy(int id) => records.Update(records.Find(id)); // GOOD: a named policy is still restrictive
    }
}
