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
}
