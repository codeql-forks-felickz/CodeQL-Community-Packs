using System;
using System.ServiceModel;
using System.ServiceModel.Description;
using Microsoft.AspNetCore.Authorization;

namespace QueryTest
{
    public sealed class DerivedAuthorizeAttribute : AuthorizeAttribute { }

    [AttributeUsage(AttributeTargets.Method, Inherited = true)]
    public sealed class WcfAuthorizationAttribute : Attribute, IOperationBehavior { }

    [AttributeUsage(AttributeTargets.Class, Inherited = true)]
    public sealed class InheritedAuthorizationAttribute : Attribute, IServiceBehavior { }

    [AttributeUsage(AttributeTargets.Class, Inherited = false)]
    public sealed class NonInheritedAuthorizationAttribute : Attribute, IServiceBehavior { }

    [ServiceContract]
    public class AdditionalService
    {
        [OperationContract]
        public void UpdateHeaders(int id) // $ Alert
        {
            Console.WriteLine(OperationContext.Current.IncomingMessageHeaders);
            Console.WriteLine(id);
        }

        [OperationContract]
        public void UpdateWithSecurityContext(int id)
        {
            if (OperationContext.Current.ServiceSecurityContext.PrimaryIdentity.Name != "owner")
                throw new UnauthorizedAccessException();
            Console.WriteLine(id);
        }

        [OperationContract]
        [Authorize(Roles = "Operator")]
        public void UpdateWithRoles(int id) { Console.WriteLine(id); } // $ Alert

        [OperationContract]
        [DerivedAuthorize]
        public void UpdateWithDerivedFilter(int id) { Console.WriteLine(id); } // $ Alert

        [OperationContract]
        [WcfAuthorization]
        public void UpdateWithWcfBehavior(int id) { Console.WriteLine(id); }
    }

    [InheritedAuthorization]
    public abstract class InheritedAuthorizedBase { }

    [ServiceContract]
    public class InheritedAuthorizedService : InheritedAuthorizedBase
    {
        [OperationContract]
        public void UpdateProtected(int id) { Console.WriteLine(id); }
    }

    [NonInheritedAuthorization]
    public abstract class NonInheritedAuthorizedBase { }

    [ServiceContract]
    public class NonInheritedAuthorizedService : NonInheritedAuthorizedBase
    {
        [OperationContract]
        public void UpdateUnprotected(int id) { Console.WriteLine(id); } // $ Alert
    }

    [AttributeUsage(AttributeTargets.Method)]
    public sealed class MisplacedServiceAuthorizationAttribute : Attribute, IServiceBehavior { }

    [AttributeUsage(AttributeTargets.Class)]
    public sealed class MisplacedOperationAuthorizationAttribute : Attribute, IOperationBehavior { }

    [ServiceContract]
    public class MisplacedServiceBehavior
    {
        [OperationContract]
        [MisplacedServiceAuthorization]
        public void UpdateUnprotected(int id) { Console.WriteLine(id); } // $ Alert
    }

    [ServiceContract]
    [MisplacedOperationAuthorization]
    public class MisplacedOperationBehavior
    {
        [OperationContract]
        public void UpdateUnprotected(int id) { Console.WriteLine(id); } // $ Alert
    }

    public static class AuthorRepository
    {
        public static string GetAuthor() => "author";
    }

    [AttributeUsage(AttributeTargets.Class)]
    public sealed class AuthorLoggingAttribute : Attribute, IServiceBehavior { }

    public static class AuthorizationService
    {
        public static bool Verify() => true;
    }

    [ServiceContract]
    public class SecondReviewService
    {
        [OperationContract]
        public void UpdateAuthor(int id) // $ Alert
        {
            Console.WriteLine(AuthorRepository.GetAuthor());
            Console.WriteLine(id);
        }

        [OperationContract]
        public void UpdateWithUnusedLambda(int id) // $ Alert
        {
            Func<bool> allowed = () => System.Threading.Thread.CurrentPrincipal.IsInRole("Operator");
            Console.WriteLine(id);
        }

        [OperationContract]
        public void UpdateWithAuthorizationService(int id)
        {
            if (!AuthorizationService.Verify())
                throw new UnauthorizedAccessException();
            Console.WriteLine(id);
        }

        [OperationContract]
        public void DeleteExpression(int id) => Console.WriteLine(id); // $ Alert
    }

    [ServiceContract]
    [AuthorLogging]
    public class AuthorLoggingService
    {
        [OperationContract]
        public void UpdateAuthor(int id) { Console.WriteLine(id); } // $ Alert
    }

    [ServiceContract]
    public interface IReviewedContract
    {
        [OperationContract]
        void UpdateNamedResource(int id);

        [OperationContract]
        [WcfAuthorization]
        void UpdateWithContractBehavior(int id);
    }

    public class ReviewedContract : IReviewedContract
    {
        public void UpdateNamedResource(int value) { Console.WriteLine(value); } // $ Alert

        public void UpdateWithContractBehavior(int id) { Console.WriteLine(id); }
    }

    public static class RoleRepository
    {
        public static string LoadRole(int id) => "role";
    }

    [ServiceContract]
    public class RoleService
    {
        private int lastId;

        private static void Store(int id) { Console.WriteLine(id); }

        [OperationContract]
        public void UpdateRole(int id) { Store(id); } // $ Alert

        [OperationContract]
        public void DeleteRole(int id) { Console.WriteLine(lastId); } // $ Alert

        [OperationContract]
        public void SaveRole(int id) { Console.WriteLine(RoleRepository.LoadRole(id)); } // $ Alert
    }

    [ServiceContract]
    public class AuthorizationManagementService
    {
        private static void Store(int id) { Console.WriteLine(id); }

        [OperationContract]
        public void UpdatePolicy(int id) { Store(id); } // $ Alert
    }

    public static class PermissionRepository
    {
        public static bool HasPermission(int id) => true;
    }

    [ServiceContract]
    public class PermissionCheckedService
    {
        [OperationContract]
        public void UpdateChecked(int id)
        {
            if (!PermissionRepository.HasPermission(id))
                throw new UnauthorizedAccessException();
            Console.WriteLine(id);
        }
    }
}
