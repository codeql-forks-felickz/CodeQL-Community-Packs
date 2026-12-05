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

    [ServiceContract]
    public interface IInheritedUnauthenticatedService
    {
        [OperationContract]
        void UpdateUnauthenticated(int id);
    }

    [Authorize]
    public abstract class OpenServiceBase : IInheritedUnauthenticatedService
    {
        private readonly RecordStore records = new RecordStore();

        public void UpdateUnauthenticated(int id) => records.Update(records.Find(id)); // GOOD for this query: the concrete service does not inherit the class attribute
    }

    public class InheritedUnauthenticatedService : OpenServiceBase { }

    [ServiceContract]
    public interface IInheritedAuthenticatedService
    {
        [OperationContract]
        void UpdateInheritedRecord(int id);
    }

    [Authorize(Roles = "Administrator")]
    public abstract class RestrictedServiceBase : IInheritedAuthenticatedService
    {
        private readonly RecordStore records = new RecordStore();

        [Authorize]
        public void UpdateInheritedRecord(int id) => records.Update(records.Find(id)); // BAD: only the method attribute is applied
    }

    public class InheritedAuthenticatedService : RestrictedServiceBase { }

    [ServiceContract]
    public interface IInheritedRoleService
    {
        [OperationContract]
        void UpdateRestrictedRecord(int id);
    }

    public abstract class RoleServiceBase : IInheritedRoleService
    {
        private readonly RecordStore records = new RecordStore();

        [Authorize]
        public void UpdateRestrictedRecord(int id) => records.Update(records.Find(id)); // GOOD: the concrete service restricts access
    }

    [Authorize(Roles = "Administrator")]
    public class InheritedRoleService : RoleServiceBase { }

    [ServiceContract]
    public interface IInheritedClassService
    {
        [OperationContract]
        void UpdateClassScopedRecord(int id);
    }

    public abstract class ClassServiceBase : IInheritedClassService
    {
        private readonly RecordStore records = new RecordStore();

        public void UpdateClassScopedRecord(int id) => records.Update(records.Find(id)); // BAD: the concrete service only requires authentication
    }

    [Authorize]
    public class InheritedClassService : ClassServiceBase { }

    [System.ServiceModel.ServiceContract]
    public interface IInheritedLegacyService
    {
        [System.ServiceModel.OperationContract]
        void UpdateLegacyRecord(int id);
    }

    public abstract class LegacyServiceBase : IInheritedLegacyService
    {
        private readonly RecordStore records = new RecordStore();

        [Authorize]
        public void UpdateLegacyRecord(int id) => records.Update(records.Find(id)); // BAD: the derived service is registered with CoreWCF
    }

    public class InheritedLegacyService : LegacyServiceBase { }

    public static class InheritedCoreServiceConfiguration
    {
        public static void Configure(CoreWCF.Configuration.IServiceBuilder builder)
        {
            builder.AddService<InheritedUnauthenticatedService>();
            builder.AddService<InheritedAuthenticatedService>();
            builder.AddService<InheritedRoleService>();
            builder.AddService<InheritedClassService>();
            builder.AddService<InheritedLegacyService>();
        }
    }

    [Route("null-metadata")]
    public class NullMetadataController : Controller
    {
        private const string NullValue = null;
        private const string NullAlias = NullValue;
        private readonly RecordStore records = new RecordStore();

        [Authorize(Roles = NullValue)]
        [HttpPut]
        public void ReplaceConstantNullRoles(int id) => records.Update(records.Find(id)); // BAD: null adds no role restriction

        [Authorize(Policy = NullAlias)]
        [HttpPut]
        public void ReplaceConstantNullPolicy(int id) => records.Update(records.Find(id)); // BAD: null uses the default policy

        [Authorize(Roles = default(string))]
        [HttpPut]
        public void ReplaceDefaultRoles(int id) => records.Update(records.Find(id)); // BAD: null adds no role restriction

        [Authorize(Policy = (string)null)]
        [HttpPut]
        public void ReplaceCastNullPolicy(int id) => records.Update(records.Find(id)); // BAD: null uses the default policy
    }

    [ServiceContract]
    public interface IRestrictedOverrideService
    {
        [OperationContract]
        void UpdateRestrictedOverride(int id);
    }

    public abstract class RestrictedOverrideBase : IRestrictedOverrideService
    {
        [Authorize]
        public virtual void UpdateRestrictedOverride(int id) { new RecordStore().Update(new RecordStore().Find(id)); }
    }

    public class RestrictedOverrideService : RestrictedOverrideBase
    {
        [Authorize(Roles = "Administrator")]
        public override void UpdateRestrictedOverride(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // GOOD: the override is restrictive
    }

    [ServiceContract]
    public interface IOpenOverrideService
    {
        [OperationContract]
        void UpdateOpenOverride(int id);
    }

    public abstract class OpenOverrideBase : IOpenOverrideService
    {
        [Authorize(Roles = "Administrator")]
        public virtual void UpdateOpenOverride(int id) { new RecordStore().Update(new RecordStore().Find(id)); }
    }

    public class OpenOverrideService : OpenOverrideBase
    {
        [Authorize]
        public override void UpdateOpenOverride(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // BAD: only the override's metadata applies
    }

    [ServiceContract]
    public interface IReimplementedService
    {
        [OperationContract]
        void UpdateReimplemented(int id);
    }

    public abstract class ReimplementedServiceBase : IReimplementedService
    {
        [Authorize]
        public void UpdateReimplemented(int id) { new RecordStore().Update(new RecordStore().Find(id)); }
    }

    public class ReimplementedService : ReimplementedServiceBase, IReimplementedService
    {
        [Authorize(Roles = "Administrator")]
        public new void UpdateReimplemented(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // GOOD: the interface maps to this method
    }

    [ServiceContract]
    public interface IDerivedContractService
    {
        [OperationContract]
        void UpdateDerivedContract(int id);
    }

    public abstract class UnboundServiceBase
    {
        [Authorize]
        public void UpdateDerivedContract(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // BAD: the derived service binds this inherited method
    }

    public class DerivedContractService : UnboundServiceBase, IDerivedContractService { }

    [ServiceContract]
    public interface IExplicitInheritedService
    {
        [OperationContract]
        void UpdateExplicitRecord(int id);
    }

    public abstract class ExplicitServiceBase : IExplicitInheritedService
    {
        [Authorize]
        void IExplicitInheritedService.UpdateExplicitRecord(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // BAD: the inherited explicit implementation requires only authentication
    }

    public class ExplicitInheritedService : ExplicitServiceBase { }

    [ServiceContract]
    public interface IGenericInheritedService
    {
        [OperationContract]
        void UpdateGenericRecord(int id);
    }

    public abstract class GenericServiceBase<T> : IGenericInheritedService
    {
        [Authorize]
        public void UpdateGenericRecord(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // BAD: the constructed service inherits this method
    }

    public class GenericInheritedService : GenericServiceBase<int> { }

    public static class OverrideCoreServiceConfiguration
    {
        public static void Configure(CoreWCF.Configuration.IServiceBuilder builder)
        {
            builder.AddService<RestrictedOverrideService>();
            builder.AddService<OpenOverrideService>();
            builder.AddService<ReimplementedService>();
            builder.AddService<DerivedContractService>();
            builder.AddService<ExplicitInheritedService>();
            builder.AddService<GenericInheritedService>();
        }
    }

    [ServiceContract]
    public interface IGenericContract<T>
    {
        [OperationContract]
        void UpdateGenericContract(int id);
    }

    public class ConstructedContractService : IGenericContract<int>
    {
        [Authorize]
        public void UpdateGenericContract(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // BAD: the constructed contract requires only authentication
    }

    public abstract class GenericOverrideBase<T> : IGenericContract<T>
    {
        [Authorize]
        public virtual void UpdateGenericContract(int id) { new RecordStore().Update(new RecordStore().Find(id)); }
    }

    public class GenericRestrictedOverrideService : GenericOverrideBase<int>
    {
        [Authorize(Roles = "Administrator")]
        public override void UpdateGenericContract(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // GOOD: the override is restrictive
    }

    public class GenericOpenOverrideService : GenericOverrideBase<string>
    {
        [Authorize]
        public override void UpdateGenericContract(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // BAD: the override requires only authentication
    }

    public abstract class GenericReimplementationBase<T> : IGenericContract<T>
    {
        [Authorize]
        public void UpdateGenericContract(int id) { new RecordStore().Update(new RecordStore().Find(id)); }
    }

    public class GenericRestrictedReimplementationService : GenericReimplementationBase<int>, IGenericContract<int>
    {
        [Authorize(Roles = "Administrator")]
        public new void UpdateGenericContract(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // GOOD: the interface maps to this method
    }

    [System.ServiceModel.ServiceContract]
    public interface ILegacyGenericContract<T>
    {
        [System.ServiceModel.OperationContract]
        void UpdateGenericRegistered(int id);
    }

    [Authorize]
    public class GenericRegisteredService<T> : ILegacyGenericContract<T>
    {
        public void UpdateGenericRegistered(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // BAD: the registered constructed service requires only authentication
    }

    [Authorize(Roles = "Administrator")]
    public class RestrictedGenericRegisteredService<T> : ILegacyGenericContract<T>
    {
        [Authorize]
        public void UpdateGenericRegistered(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // GOOD: the constructed service is restrictive
    }

    [System.ServiceModel.ServiceContract]
    public interface ILegacyGenericInheritedContract<T>
    {
        [System.ServiceModel.OperationContract]
        void UpdateGenericInherited(int id);
    }

    public abstract class LegacyGenericInheritedBase<T> : ILegacyGenericInheritedContract<T>
    {
        [Authorize]
        public void UpdateGenericInherited(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // BAD: the registered constructed service inherits this method
    }

    public class LegacyGenericInheritedService<T> : LegacyGenericInheritedBase<T> { }

    [System.ServiceModel.ServiceContract]
    public interface ILegacyGenericReimplementedContract<T>
    {
        [System.ServiceModel.OperationContract]
        void UpdateGenericReimplemented(int id);
    }

    public abstract class LegacyGenericReimplementedBase<T> : ILegacyGenericReimplementedContract<T>
    {
        [Authorize]
        public void UpdateGenericReimplemented(int id) { new RecordStore().Update(new RecordStore().Find(id)); }
    }

    public class LegacyGenericReimplementedService<T> : LegacyGenericReimplementedBase<T>, ILegacyGenericReimplementedContract<T>
    {
        [Authorize(Roles = "Administrator")]
        public new void UpdateGenericReimplemented(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // GOOD: the interface maps to this method
    }

    public static class GenericCoreServiceConfiguration
    {
        public static void Configure(CoreWCF.Configuration.IServiceBuilder builder)
        {
            builder.AddService<GenericRegisteredService<int>>();
            builder.AddService<RestrictedGenericRegisteredService<int>>();
            builder.AddService<LegacyGenericInheritedService<int>>();
            builder.AddService<LegacyGenericReimplementedService<int>>();
        }
    }

    [ServiceContract]
    public interface IMultipleGenericContracts<T>
    {
        [OperationContract]
        void UpdateMultipleGeneric(int id);
    }

    public abstract class MultipleGenericBase<T> : IMultipleGenericContracts<T>
    {
        [Authorize]
        public void UpdateMultipleGeneric(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // BAD: this interface instance still maps to the inherited method
    }

    public class MultipleGenericService : MultipleGenericBase<int>, IMultipleGenericContracts<string>
    {
        [Authorize(Roles = "Administrator")]
        void IMultipleGenericContracts<string>.UpdateMultipleGeneric(int id) { new RecordStore().Update(new RecordStore().Find(id)); }
    }

    public abstract class DerivedAuthorizationBaseController : Controller
    {
        [HttpPut]
        public void ReplaceDerivedAuthorization(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // BAD: one derived controller requires only authentication
    }

    [Authorize]
    public class OpenDerivedController : DerivedAuthorizationBaseController { }

    [Authorize(Roles = "Administrator")]
    public class RestrictedSiblingController : DerivedAuthorizationBaseController { }

    [Authorize]
    public abstract class RestrictedInheritedBaseController : Controller
    {
        [HttpPut]
        public void ReplaceRestrictedInherited(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // GOOD: the derived controller restricts access
    }

    [Authorize(Roles = "Administrator")]
    public class RestrictedInheritedController : RestrictedInheritedBaseController { }

    [Authorize]
    public abstract class AnonymousInheritedBaseController : Controller
    {
        [HttpPut]
        public void ReplaceAnonymousInherited(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // GOOD for this query: the derived controller allows anonymous access
    }

    [AllowAnonymous]
    public class AnonymousInheritedController : AnonymousInheritedBaseController { }

    public abstract class GenericDerivedBaseController<T> : Controller
    {
        [HttpPut]
        public void ReplaceGenericDerived(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // BAD: the constructed base method is exposed by an authenticated controller

        [NonAction]
        [HttpPut]
        public void ReplaceGenericNonAction(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // GOOD: the method is not an action

        [HttpPut]
        public void ReplaceGenericExpression(int id) => new RecordStore().Update(new RecordStore().Find(id)); // BAD: expression-bodied inherited action
    }

    [Authorize]
    public class GenericDerivedController : GenericDerivedBaseController<int> { }

    [Authorize]
    public abstract class GenericRestrictedBaseController<T> : Controller
    {
        [HttpPut]
        public void ReplaceGenericRestricted(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // GOOD: the derived controller restricts access
    }

    [Authorize(Roles = "Administrator")]
    public class GenericRestrictedController : GenericRestrictedBaseController<int> { }

    [Authorize]
    public abstract class RestrictedOverrideBaseController : Controller
    {
        [HttpPut]
        public virtual void ReplaceRestrictedOverride(int id) { new RecordStore().Update(new RecordStore().Find(id)); }
    }

    [Authorize(Roles = "Administrator")]
    public class RestrictedOverrideController : RestrictedOverrideBaseController
    {
        public override void ReplaceRestrictedOverride(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // GOOD: the derived controller restricts access
    }

    public abstract class OpenOverrideBaseController : Controller
    {
        [Authorize]
        [HttpPut]
        public virtual void ReplaceOpenOverride(int id) { new RecordStore().Update(new RecordStore().Find(id)); }
    }

    public class OpenOverrideController : OpenOverrideBaseController
    {
        public override void ReplaceOpenOverride(int id) { new RecordStore().Update(new RecordStore().Find(id)); } // BAD: the override inherits the authentication-only attribute
    }
}
